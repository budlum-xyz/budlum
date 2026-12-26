//! `bud sync <folder>`.
//!
//! The device remembers, for every path, the version it last saw there. A
//! path whose content is another one was changed here; a version that no
//! longer stands was changed elsewhere; and a file changed on both sides is
//! written over the version both had seen, so that both stand and get names
//! of their own.

use crate::{is_own, kind_of};
use bud_circle::circle::{Circle, CircleError, New};
use bud_circle::shelf::Kit;
use bud_core::circle_book::{Fate, Id};
use bud_core::content_id::ContentId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// The folder's own corner: what is on its way in or out.
const CORNER: &str = ".bud";
/// A file longer than this stays where it is and is named in the report.
pub const LONGEST: u64 = 16 << 30;

/// What stood at a path when it was last seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    /// The version.
    pub version: Id,
    /// The digest of its content.
    pub digest: [u8; 32],
    /// Its length.
    pub len: u64,
    /// The file's own time, in nanoseconds: an unchanged one is not read.
    pub time: u128,
}

/// What a device remembers of a folder between two runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    /// Path to what was there.
    pub seen: BTreeMap<String, Seen>,
}

/// What a run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Did {
    /// Paths taken into the circle.
    pub sent: Vec<String>,
    /// Paths written into the folder.
    pub written: Vec<String>,
    /// Paths that went to the bin, here or there.
    pub binned: Vec<String>,
    /// Names no folder may hold, files too long, and links.
    pub left: Vec<String>,
}

/// Why a run stopped. What it had done stays done, and the next run goes on.
///
/// Convenience: the refusal of a `folder` round, which
/// `crates/bud-home/src/deeds.rs` runs.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// The circle.
    #[error(transparent)]
    Circle(#[from] CircleError),
    /// The folder.
    #[error("{0}: {1}")]
    Folder(PathBuf, io::Error),
}

fn at<T>(path: &Path, done: io::Result<T>) -> Result<T, SyncError> {
    done.map_err(|e| SyncError::Folder(path.to_owned(), e))
}

/// The path of `name` under `root`; `None` for a name another device chose
/// that would leave the folder or that no system takes.
#[must_use]
pub fn path_of(root: &Path, name: &str) -> Option<PathBuf> {
    let mut path = root.to_owned();
    for part in name.split('/') {
        let bad = part.is_empty()
            || part == "."
            || part == ".."
            || part.len() > 255
            || part.ends_with([' ', '.'])
            || part.chars().any(|c| {
                c.is_control() || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            });
        if bad {
            return None;
        }
        path.push(part);
    }
    (!name.starts_with(CORNER)).then_some(path)
}

struct Found {
    len: u64,
    time: u128,
}

fn found_at(meta: &fs::Metadata) -> Found {
    let time = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Found {
        len: meta.len(),
        time,
    }
}

/// Every file under `root`. A link is not followed: what it leads to is not
/// in the folder.
fn scan(root: &Path, did: &mut Did) -> Result<BTreeMap<String, Found>, SyncError> {
    let mut out = BTreeMap::new();
    let mut folders = vec![(root.to_owned(), String::new())];
    while let Some((folder, before)) = folders.pop() {
        for entry in at(&folder, fs::read_dir(&folder))? {
            let entry = at(&folder, entry)?;
            let path = entry.path();
            let Some(part) = entry.file_name().to_str().map(str::to_owned) else {
                did.left.push(path.display().to_string());
                continue;
            };
            if before.is_empty() && part == CORNER {
                continue;
            }
            let name = format!("{before}{part}");
            let meta = at(&path, fs::symlink_metadata(&path))?;
            if meta.is_dir() {
                folders.push((path, format!("{name}/")));
            } else if !meta.is_file() || meta.len() > LONGEST || path_of(root, &name).is_none() {
                did.left.push(name);
            } else {
                out.insert(name, found_at(&meta));
            }
        }
    }
    Ok(out)
}

/// Whether every folder between `root` and `path` is one, and no link that
/// leads out of `root`.
fn is_inside(root: &Path, path: &Path) -> bool {
    let Ok(rest) = path.strip_prefix(root) else {
        return false;
    };
    let mut here = root.to_owned();
    let mut parts: Vec<_> = rest.components().collect();
    parts.pop();
    parts.into_iter().all(|part| {
        here.push(part);
        fs::symlink_metadata(&here).map_or(true, |m| m.is_dir())
    })
}

/// Writes `content` to `path`, whole or not at all.
fn write_whole(root: &Path, path: &Path, content: &[u8]) -> io::Result<Found> {
    let corner = root.join(CORNER);
    fs::create_dir_all(&corner)?;
    let half = corner.join("coming");
    fs::write(&half, content)?;
    if !is_inside(root, path) {
        return Err(io::Error::other("a link leads out of the folder"));
    }
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    fs::rename(&half, path)?;
    Ok(found_at(&fs::symlink_metadata(path)?))
}

/// Removes the empty folders above `path`.
fn sweep(root: &Path, path: &Path) {
    let mut folder = path.parent();
    while let Some(here) = folder.filter(|f| *f != root) {
        if fs::remove_dir(here).is_err() {
            break;
        }
        folder = here.parent();
    }
}

/// Brings `root` and `circle` together, and writes what is new.
///
/// # Errors
///
/// [`SyncError`].
pub fn sync(
    kit: &mut Kit<'_>,
    circle: &mut Circle,
    root: &Path,
    memory: &mut Memory,
) -> Result<Did, SyncError> {
    let mut did = Did::default();
    circle.sync(kit)?;
    from_folder(kit, circle, root, memory, &mut did)?;
    if circle.has_unsaid() {
        circle.flush(kit)?;
    }
    into_folder(kit, circle, root, memory, &mut did)?;
    Ok(did)
}

/// What was changed here goes into the circle.
fn from_folder(
    kit: &mut Kit<'_>,
    circle: &mut Circle,
    root: &Path,
    memory: &mut Memory,
    did: &mut Did,
) -> Result<(), SyncError> {
    let here = scan(root, did)?;
    let files = circle.files();
    let named = files.named();
    let mut changed = Vec::new();
    for (name, found) in &here {
        let seen = memory.seen.get(name);
        if seen.is_some_and(|s| s.len == found.len && s.time == found.time) {
            continue;
        }
        let path = root.join(name);
        let content = at(&path, fs::read(&path))?;
        let digest = ContentId::public(&content).digest;
        let known = seen
            .filter(|s| s.digest == digest)
            .map(|s| s.version)
            // The same file that another device brought already.
            .or_else(|| {
                named
                    .get(name)
                    .filter(|row| row.version.digest == digest)
                    .map(|row| row.version.version)
            });
        if let Some(version) = known {
            let seen = Seen {
                version,
                digest,
                len: found.len,
                time: found.time,
            };
            memory.seen.insert(name.clone(), seen);
        } else {
            changed.push((name.clone(), digest, content));
        }
    }
    let mut gone: BTreeMap<String, Seen> = memory
        .seen
        .iter()
        .filter(|(name, _)| !here.contains_key(*name))
        .map(|(name, seen)| (name.clone(), seen.clone()))
        .collect();
    for (name, digest, content) in changed {
        let over = memory.seen.get(&name).map(|s| s.version).or_else(|| {
            // A file that lay under another name and was moved.
            let from = gone
                .iter()
                .find(|(_, s)| s.digest == digest)
                .map(|(from, _)| from.clone())?;
            memory.seen.remove(&from);
            gone.remove(&from).map(|s| s.version)
        });
        let found = here.get(&name);
        let time = found.map_or(0, |f| f.time);
        let new = New {
            name: name.clone(),
            kind: kind_of(&name).to_owned(),
            time: u64::try_from(time / 1_000_000_000).unwrap_or(0),
            over: over.into_iter().collect(),
        };
        let len = content.len() as u64;
        let version = circle.add(kit, new, content)?;
        let seen = Seen {
            version,
            digest,
            len,
            time,
        };
        memory.seen.insert(name.clone(), seen);
        did.sent.push(name);
    }
    for (name, seen) in gone {
        memory.seen.remove(&name);
        // A file that was changed elsewhere meanwhile comes back.
        let stands = files
            .standing()
            .any(|row| row.version.version == seen.version);
        if !stands {
            continue;
        }
        match circle.bin(&[seen.version], kit.now) {
            Ok(()) => did.binned.push(name),
            // Somebody else's file of a shared circle: it comes back.
            Err(CircleError::NotYours) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// What was changed elsewhere goes into the folder.
fn into_folder(
    kit: &mut Kit<'_>,
    circle: &mut Circle,
    root: &Path,
    memory: &mut Memory,
    did: &mut Did,
) -> Result<(), SyncError> {
    let files = circle.files();
    let wanted: BTreeMap<String, (Id, [u8; 32])> = files
        .named()
        .into_iter()
        .filter(|(_, row)| !is_own(&row.version.kind))
        .map(|(name, row)| (name, (row.version.version, row.version.digest)))
        .collect();
    let waiting: BTreeSet<Id> = circle.waiting().map(|v| v.version).collect();
    // What stands at a path that is another's now steps aside first, so that
    // two files can take each other's names.
    let corner = root.join(CORNER);
    let mut aside: BTreeMap<Id, PathBuf> = BTreeMap::new();
    let displaced: Vec<String> = memory
        .seen
        .iter()
        .filter(|(name, seen)| {
            !waiting.contains(&seen.version)
                && wanted.get(*name).is_none_or(|(v, _)| *v != seen.version)
        })
        .map(|(name, _)| name.clone())
        .collect();
    for name in displaced {
        let path = root.join(&name);
        let Some(seen) = memory.seen.get(&name) else {
            continue;
        };
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                let found = found_at(&meta);
                if found.len != seen.len || found.time != seen.time {
                    // Changed since the scan: the next run takes it in.
                    continue;
                }
                at(&corner, fs::create_dir_all(&corner))?;
                let to = corner.join(hex::encode(seen.version));
                at(&path, fs::rename(&path, &to))?;
                aside.insert(seen.version, to);
                sweep(root, &path);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(SyncError::Folder(path, e)),
        }
        memory.seen.remove(&name);
    }
    for (name, (version, digest)) in &wanted {
        if memory.seen.contains_key(name) {
            continue;
        }
        let Some(path) = path_of(root, name) else {
            did.left.push(name.clone());
            continue;
        };
        if fs::symlink_metadata(&path).is_ok() {
            // Something came here since the scan.
            continue;
        }
        let content = match aside.remove(version) {
            Some(from) => {
                let content = at(&from, fs::read(&from))?;
                at(&from, fs::remove_file(&from))?;
                content
            }
            None => circle.read(kit, version)?,
        };
        let found = at(&path, write_whole(root, &path, &content))?;
        let seen = Seen {
            version: *version,
            digest: *digest,
            len: found.len,
            time: found.time,
        };
        memory.seen.insert(name.clone(), seen);
        did.written.push(name.clone());
    }
    for (version, from) in aside {
        at(&from, fs::remove_file(&from))?;
        if let Some(row) = files.row(&version) {
            if matches!(row.fate, Fate::Binned(_) | Fate::Gone(_)) {
                did.binned.push(row.version.name.clone());
            }
        }
    }
    Ok(())
}

/// Takes the file `name` out of the bin; the next run writes it back.
///
/// # Errors
///
/// [`CircleError::Unknown`] when nothing of that name is in the bin.
pub fn restore(circle: &mut Circle, name: &str, now: u64) -> Result<(), CircleError> {
    let files = circle.files();
    let version = files
        .rows()
        .filter(|row| row.version.name == name)
        .filter_map(|row| match row.fate {
            Fate::Binned(when) => Some((when, row.version.version)),
            _ => None,
        })
        .max()
        .ok_or(CircleError::Unknown)?;
    circle.back(&[version.1], now)
}
