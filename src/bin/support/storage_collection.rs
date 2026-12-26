//! `bud storage put-collection`: the files of a directory as one collection.
//!
//! The files go in by name, each as a QR video that leans on the nearest of
//! those before it (`bud_core::collection`), into volumes of this wallet.
//! The catalog lists the volumes as `<name>`, `<name>/2`, `<name>/3`; run
//! again with new files in the directory, the command writes only those,
//! leaning on what stands.

use super::members::{pack, Batch, Listed, Reached, BATCH_KIND};
use super::{create_private_dir, parse_key, Lifetime, ObjectKey, Session, Value};
use budlum_core::bud::collection::{Kept, Reader, Writer};
use budlum_core::bud::film_process::{digest, Machine};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The longest file of a collection: all it leans on is played beside it.
const MAX_FILE_BYTES: u64 = 64 << 20;
/// Bytes a member's row and its line in the manifest take, at most, besides
/// its name and its sources.
const LINE_BYTES: u64 = 400;
const SOURCE_BYTES: u64 = 70;

/// A directory of this run, gone with it.
struct Room(PathBuf);

impl Room {
    fn new(s: &Session, what: &str) -> Result<Self, String> {
        let path = s
            .state_dir
            .join(format!(".bud-{what}-{}", std::process::id()));
        create_private_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The collection a volume listed as `name` is of.
fn base_of(name: &str) -> &str {
    match name.rsplit_once('/') {
        Some((base, n)) if n.parse::<u32>().is_ok_and(|n| n > 1) => base,
        _ => name,
    }
}

/// The place of a volume in its collection.
fn place_of(name: &str) -> u32 {
    name.strip_prefix(base_of(name))
        .and_then(|n| n.strip_prefix('/')?.parse().ok())
        .unwrap_or(1)
}

/// The volumes of the collection `name`, the first one first.
fn volumes(s: &Session, name: &str) -> Result<Vec<Batch>, String> {
    let view = s.load_catalog()?.0.view();
    let mut found: Vec<(u32, ObjectKey)> = view
        .entries
        .values()
        .filter(|e| e.kind == BATCH_KIND && base_of(&e.name) == name)
        .map(|e| (place_of(&e.name), e.object))
        .collect();
    found.sort_unstable();
    found
        .iter()
        .map(|(_, object)| Batch::open(s, &hex::encode(object)))
        .collect()
}

/// Where each stored digest of the open volumes is.
struct Shelf {
    volumes: Vec<(Batch, Vec<Listed>)>,
    at: BTreeMap<ObjectKey, (usize, u32)>,
}

impl Shelf {
    fn new(volumes: Vec<Batch>) -> Result<Self, String> {
        let mut shelf = Self {
            volumes: Vec::new(),
            at: BTreeMap::new(),
        };
        for volume in volumes {
            let listed = volume.manifest()?;
            for (i, l) in (1u32..).zip(&listed) {
                if let Some(kept) = &l.kept {
                    let place = (shelf.volumes.len(), i);
                    shelf.at.entry(parse_key(&kept.stored)?).or_insert(place);
                }
            }
            shelf.volumes.push((volume, listed));
        }
        Ok(shelf)
    }

    fn find(&self, stored: &ObjectKey) -> Result<(Vec<u8>, Kept), String> {
        let gone = || {
            format!(
                "the member {} the collection leans on is gone",
                hex::encode(stored)
            )
        };
        let (volume, index) = self.at.get(stored).ok_or_else(gone)?;
        let (batch, listed) = self.volumes.get(*volume).ok_or_else(gone)?;
        let kept = usize::try_from(*index)
            .ok()
            .and_then(|i| listed.get(i.checked_sub(1)?)?.kept.clone())
            .ok_or_else(gone)?;
        Ok((batch.reached(*index)?.content()?, kept))
    }
}

/// The content of a member that is stored as a QR video.
pub(super) fn played(s: &Session, member: &Reached, stored: Vec<u8>) -> Result<Vec<u8>, String> {
    let view = s.load_catalog()?.0.view();
    let volumes = match view.entries.get(&member.volume) {
        Some(e) => volumes(s, base_of(&e.name))?,
        None => vec![Batch::open(s, &hex::encode(member.volume))?],
    };
    let shelf = Shelf::new(volumes)?;
    let room = Room::new(s, "collection")?;
    let spool = room.0.join("asked");
    std::fs::write(&spool, &stored).map_err(|e| e.to_string())?;
    let digest = digest(&spool).map_err(|e| e.to_string())?;
    if !shelf.at.contains_key(&digest) {
        // The bytes of a video somebody stored as such.
        return Ok(stored);
    }
    let machine = Machine::find().ok();
    let mut reader = Reader::new(machine.as_ref(), &room.0);
    let path = reader.content(&digest, &mut |d| shelf.find(d))?;
    std::fs::read(path).map_err(|e| e.to_string())
}

/// Refuse to delete a member that others of its collection are played with.
pub(super) fn refuse_if_leaned_on(s: &Session, member: &Reached) -> Result<(), String> {
    let view = s.load_catalog()?.0.view();
    let Some(entry) = view.entries.get(&member.volume) else {
        return Ok(());
    };
    let volumes = volumes(s, base_of(&entry.name))?
        .into_iter()
        .map(|v| Ok((v.object, v.manifest().unwrap_or_default())))
        .collect::<Result<Vec<_>, String>>()?;
    let own = usize::try_from(member.proof.index)
        .ok()
        .and_then(|i| i.checked_sub(1));
    let line = volumes
        .iter()
        .find(|(object, _)| *object == member.volume)
        .and_then(|(_, listed)| listed.get(own?)?.kept.as_ref());
    let Some(line) = line else {
        return Ok(());
    };
    let leaning = volumes.iter().flat_map(|(_, listed)| listed).find(|l| {
        l.kept
            .as_ref()
            .is_some_and(|k| k.sources.contains(&line.stored))
    });
    match leaning {
        Some(l) => Err(format!(
            "`{}` is played with this member: delete it first",
            l.name
        )),
        None => Ok(()),
    }
}

/// The files of `dir` by name.
fn files_of(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let bad = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(bad)? {
        let path = entry.map_err(bad)?.path();
        let meta = std::fs::symlink_metadata(&path).map_err(bad)?;
        if !meta.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{}: the name is not UTF-8", path.display()))?
            .to_owned();
        if meta.len() == 0 || meta.len() > MAX_FILE_BYTES {
            return Err(format!(
                "{} is {} bytes; a file of a collection has 1 to {MAX_FILE_BYTES}",
                path.display(),
                meta.len()
            ));
        }
        out.push((name, path));
    }
    if out.is_empty() {
        return Err(format!("{} holds no file", dir.display()));
    }
    out.sort();
    Ok(out)
}

/// One volume before it is packed.
#[derive(Default)]
struct Next {
    listed: Vec<Listed>,
    contents: Vec<Vec<u8>>,
    bytes: u64,
}

/// Write the files of `dir` as the collection `name`, or those of them it
/// does not hold yet.
pub(super) fn put_collection(
    s: &mut Session,
    dir: &Path,
    name: &str,
    public: bool,
    lifetime: Lifetime,
) -> Result<(), String> {
    if base_of(name) != name {
        return Err("a collection's name does not end in a number after a slash".into());
    }
    let files = files_of(dir)?;
    let (_, _, ends) = s.plan_volume_to(1, 2, lifetime)?;
    let limits = *s.limits()?;
    let machine = s
        .machine()?
        .cloned()
        .ok_or("a collection is written as QR videos: install `bud-qrv` beside this program")?;
    let refs = s.refs.get().copied().unwrap_or_default();
    let room = Room::new(s, "collection")?;
    let mut writer = Writer::new(&machine, &room.0, refs);

    // What stands already, when its volume outlives none of the new ones.
    let shelf = Shelf::new(volumes(s, name)?)?;
    let mut held: BTreeMap<String, String> = BTreeMap::new();
    let mut reader = Reader::new(Some(&machine), &room.0);
    for (volume, listed) in &shelf.volumes {
        let expires = s
            .object_of(&volume.object)?
            .get("expires_at")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        for l in listed {
            let kept = l.kept.as_ref().ok_or_else(|| {
                format!("the wallet already lists `{name}`, and it is no collection")
            })?;
            held.insert(l.name.clone(), kept.content.clone());
            if expires >= ends {
                let stored = parse_key(&kept.stored)?;
                let content = reader.content(&stored, &mut |d| shelf.find(d))?;
                writer.stands(&content, shelf.find(&stored)?.0.len() as u64, kept)?;
            }
        }
    }

    let mut volumes_new = Vec::new();
    let mut next = Next::default();
    let (mut taken, mut raw, mut stored_all) = (0usize, 0u64, 0u64);
    for (file, path) in files {
        if let Some(content) = held.get(&file) {
            if *content == hex::encode(digest(&path).map_err(|e| e.to_string())?) {
                continue;
            }
            return Err(format!(
                "the collection holds another `{file}`: give the new one another name"
            ));
        }
        let len = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
        let written = writer.write(&path)?;
        // Room for the seal's own bytes.
        let bytes = written.stored.len() as u64;
        if bytes.saturating_add(256) > limits.volume_member_max_bytes {
            return Err(format!(
                "{file} is {bytes} bytes as a QR video, more than a member may have: \
                 store it with `bud storage put`"
            ));
        }
        let line = bytes
            + LINE_BYTES
            + file.len() as u64
            + SOURCE_BYTES * written.kept.sources.len() as u64;
        // The manifest is a member as well and has a member's room.
        let lines: u64 = next.bytes - next.contents.iter().map(|c| c.len() as u64).sum::<u64>();
        let full = next.bytes + line + budlum_core::bud::volume::OBJECT_HEADER_ROOM
            > limits.volume_bytes
            || lines + (line - bytes) > limits.volume_member_max_bytes - 256;
        if full {
            volumes_new.push(std::mem::take(&mut next));
        }
        println!(
            "{file}\t{len}\t{bytes}\tbeside {}",
            written.kept.sources.len()
        );
        taken += 1;
        raw += len;
        stored_all += bytes;
        next.bytes += line;
        next.listed.push(Listed {
            name: file,
            len,
            kept: Some(written.kept),
        });
        next.contents.push(written.stored);
    }
    if taken == 0 {
        println!("the collection holds every file of {}", dir.display());
        return Ok(());
    }
    volumes_new.push(next);
    println!("{taken} files, {raw} bytes as {stored_all}");
    let mut place = shelf
        .volumes
        .len()
        .try_into()
        .map_err(|_| "too many volumes")
        .map(|n: u32| n + 1)?;
    for v in volumes_new {
        let listed_as = if place == 1 {
            name.to_owned()
        } else {
            format!("{name}/{place}")
        };
        pack(s, &listed_as, &v.listed, v.contents, public, lifetime)?;
        place += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_volumes_of_a_collection_follow_its_name() {
        assert_eq!((base_of("punks"), place_of("punks")), ("punks", 1));
        assert_eq!((base_of("punks/12"), place_of("punks/12")), ("punks", 12));
        assert_eq!(base_of("a/b"), "a/b");
        assert_eq!(base_of("a/1"), "a/1");
    }

    #[test]
    fn a_directory_is_read_by_name() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["b.png", "a.png"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let names: Vec<String> = files_of(dir.path())
            .unwrap()
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert_eq!(names, ["a.png", "b.png"]);
        std::fs::write(dir.path().join("empty"), b"").unwrap();
        assert!(files_of(dir.path()).unwrap_err().contains("empty"));
    }
}
