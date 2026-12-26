//! `bud storage put-collection`: the files of a directory as one collection.
//!
//! The files go in by name, each as a QR video that leans on the nearest of
//! those before it (`bud_core::collection`), into volumes of this wallet.
//! The catalog lists the volumes as `<name>`, `<name>/2`, `<name>/3`; run
//! again with new files in the directory, the command writes only those,
//! leaning on what stands.

use super::members::{pack, Batch, Listed, Reached, BATCH_KIND};
use super::{create_private_dir, parse_key, BudTx, Lifetime, ObjectKey, Session, Value};
use budlum_core::bud::collection::{Kept, Reader, Writer};
use budlum_core::bud::film_process::{digest, Machine};
use budlum_core::bud::source_life::Leaning;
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
        let stored = &self.now(stored);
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
    // The bytes asked for are the ones at hand, whatever was written since.
    if !shelf.at.contains_key(&digest) {
        // The bytes of a video somebody stored as such.
        return Ok(stored);
    }
    let machine = Machine::find().ok();
    let mut reader = Reader::new(machine.as_ref(), &room.0);
    let path = reader.content(&digest, &mut |d| shelf.find(d))?;
    std::fs::read(path).map_err(|e| e.to_string())
}

/// The collection `volume` belongs to, with every member it holds. `None`
/// for a volume that is no collection of this wallet.
fn collection_of(s: &Session, volume: &ObjectKey) -> Result<Option<(String, Shelf)>, String> {
    let view = s.load_catalog()?.0.view();
    let Some(entry) = view.entries.get(volume).filter(|e| e.kind == BATCH_KIND) else {
        return Ok(None);
    };
    let name = base_of(&entry.name).to_owned();
    let volumes = volumes(s, &name)?;
    // A batch without a manifest, or with plain members, leans on nothing.
    if volumes.iter().any(|v| v.manifest().is_err()) {
        return Ok(None);
    }
    let shelf = Shelf::new(volumes)?;
    Ok((!shelf.at.is_empty()).then_some((name, shelf)))
}

impl Shelf {
    /// The digest and the line of member `index` of `volume`.
    fn line(&self, volume: &ObjectKey, index: u32) -> Option<&Listed> {
        let i = usize::try_from(index).ok()?.checked_sub(1)?;
        self.volumes
            .iter()
            .find(|(b, _)| b.object == *volume)
            .and_then(|(_, listed)| listed.get(i))
    }

    /// What leans on what, by the digest of the stored bytes. A member that
    /// was written again counts as it is written now.
    fn leaning(&self) -> Result<Leaning, String> {
        let mut out = Leaning::default();
        for l in self.volumes.iter().flat_map(|(_, listed)| listed) {
            let Some(kept) = &l.kept else { continue };
            let stored = self.now(&parse_key(&kept.stored)?);
            if stored != parse_key(&kept.stored)? {
                continue;
            }
            let sources = kept
                .sources
                .iter()
                .map(|s| parse_key(s).map(|s| self.now(&s)))
                .collect::<Result<_, _>>()?;
            out.holds(stored, sources, 0);
        }
        Ok(out)
    }

    /// The bytes the content stored as `stored` is stored as now.
    fn now(&self, stored: &ObjectKey) -> ObjectKey {
        let content = |(v, i): &(usize, u32)| {
            let i = usize::try_from(*i).ok()?.checked_sub(1)?;
            Some(
                self.volumes
                    .get(*v)?
                    .1
                    .get(i)?
                    .kept
                    .as_ref()?
                    .content
                    .clone(),
            )
        };
        let Some(asked) = self.at.get(stored).and_then(content) else {
            return *stored;
        };
        // Later volumes hold what was written later.
        self.at
            .iter()
            .filter(|(_, place)| content(place).as_ref() == Some(&asked))
            .max_by_key(|(_, place)| **place)
            .map_or(*stored, |(k, _)| *k)
    }
}

/// Write `members` of the collection again into a new volume, leaning on
/// nothing that is `without` or stands on it, or on nothing at all, and take
/// the old ones out. The sizes are printed before anything goes.
fn write_again(
    s: &mut Session,
    name: &str,
    shelf: &Shelf,
    members: &[ObjectKey],
    without: Option<&ObjectKey>,
) -> Result<Option<ObjectKey>, String> {
    if members.is_empty() {
        return Ok(None);
    }
    let machine = s
        .machine()?
        .cloned()
        .ok_or("a member of a collection is a QR video: install `bud-qrv` beside this program")?;
    let refs = s.refs.get().copied().unwrap_or_default();
    let room = Room::new(s, "again")?;
    let read = Room::new(s, "read")?;
    let mut reader = Reader::new(Some(&machine), &read.0);
    let mut writer = Writer::new(&machine, &room.0, refs);
    if let Some(gone) = without {
        // What leans on a member that is not told here is not leaned on.
        for l in shelf.volumes.iter().flat_map(|(_, listed)| listed) {
            let Some(kept) = &l.kept else { continue };
            let stored = parse_key(&kept.stored)?;
            if stored == *gone || members.contains(&stored) || shelf.now(&stored) != stored {
                continue;
            }
            let content = reader.content(&stored, &mut |d| shelf.find(d))?;
            writer.stands(&content, shelf.find(&stored)?.0.len() as u64, kept)?;
        }
    }
    let mut next = Next::default();
    let mut old = Vec::new();
    let mut ends = 0;
    for stored in members {
        let (volume, index) = *shelf.at.get(stored).ok_or("the member is gone")?;
        let (batch, listed) = shelf.volumes.get(volume).ok_or("the member is gone")?;
        let line = shelf
            .line(&batch.object, index)
            .ok_or("the member is gone")?;
        let content = reader.content(stored, &mut |d| shelf.find(d))?;
        let written = if without.is_some() {
            writer.write(&content)?
        } else {
            Writer::new(&machine, &room.0, refs).write(&content)?
        };
        println!(
            "{}: {} bytes, {} bytes written again beside {}",
            line.name,
            shelf.find(stored)?.0.len(),
            written.stored.len(),
            written.kept.sources.len()
        );
        debug_assert!(!listed.is_empty());
        next.listed.push(Listed {
            name: line.name.clone(),
            len: line.len,
            kept: Some(written.kept),
        });
        next.contents.push(written.stored);
        ends = ends.max(ends_of(s, &batch.object)?);
        old.push(batch.reached(index)?);
    }
    let epoch = s.plan(1, Lifetime::Epochs(1))?.epoch;
    let place = shelf
        .volumes
        .len()
        .checked_add(1)
        .ok_or("too many volumes")?;
    let object = pack(
        s,
        &format!("{name}/{place}"),
        &next.listed,
        next.contents,
        !old.iter().any(Reached::is_sealed),
        Lifetime::Epochs(ends.saturating_sub(epoch).max(1)),
    )?;
    let mut gone = Vec::new();
    for member in old {
        gone.push(s.send_bud(BudTx::DeleteMember {
            volume: member.volume,
            member: member.proof,
        })?);
    }
    s.wait_included(&gone)?;
    Ok(Some(object))
}

fn ends_of(s: &Session, volume: &ObjectKey) -> Result<u64, String> {
    s.object_of(volume)?
        .get("expires_at_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{} is not live", hex::encode(volume)))
}

/// Before `member` goes, write what is played with it again without it.
pub(super) fn free_dependents(s: &mut Session, member: &Reached) -> Result<(), String> {
    let Some((name, shelf)) = collection_of(s, &member.volume)? else {
        return Ok(());
    };
    let Some(kept) = shelf
        .line(&member.volume, member.proof.index)
        .and_then(|l| l.kept.as_ref())
    else {
        return Ok(());
    };
    let gone = parse_key(&kept.stored)?;
    let members = shelf.leaning()?.before_it_goes(&gone);
    write_again(s, &name, &shelf, &members, Some(&gone)).map(drop)
}

/// `member` as somebody else can open it: itself when it leans on nothing,
/// else its content written again alone, in a volume of its own.
pub(super) fn whole(s: &mut Session, member: Reached) -> Result<Reached, String> {
    let Some((name, shelf)) = collection_of(s, &member.volume)? else {
        return Ok(member);
    };
    let Some(kept) = shelf
        .line(&member.volume, member.proof.index)
        .and_then(|l| l.kept.as_ref())
    else {
        return Ok(member);
    };
    let stored = parse_key(&kept.stored)?;
    if shelf.leaning()?.is_whole(&stored) {
        return Ok(member);
    }
    let volume = write_again(s, &name, &shelf, &[stored], None)?
        .ok_or("the member was not written again")?;
    Batch::open(s, &hex::encode(volume))?.reached(1)
}

/// The volumes of the wallet's collections: each holds what others are
/// played with.
pub(super) fn volumes_leaned_on(s: &Session) -> Result<Vec<ObjectKey>, String> {
    let view = s.load_catalog()?.0.view();
    let mut out = Vec::new();
    for e in view.entries.values().filter(|e| e.kind == BATCH_KIND) {
        let batch = Batch::open(s, &hex::encode(e.object))?;
        if batch
            .manifest()
            .is_ok_and(|m| m.iter().any(|l| l.kept.is_some()))
        {
            out.push(e.object);
        }
    }
    Ok(out)
}

/// The other volumes of `volume`'s collection: they are renewed together,
/// for a member may be played with one of any volume.
pub(super) fn renewed_together(s: &Session, volume: &ObjectKey) -> Result<Vec<ObjectKey>, String> {
    Ok(
        collection_of(s, volume)?.map_or_else(Vec::new, |(_, shelf)| {
            shelf
                .volumes
                .iter()
                .map(|(b, _)| b.object)
                .filter(|k| k != volume)
                .collect()
        }),
    )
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
        let expires = ends_of(s, &volume.object)?;
        for l in listed {
            let kept = l.kept.as_ref().ok_or_else(|| {
                format!("the wallet already lists `{name}`, and it is no collection")
            })?;
            held.insert(l.name.clone(), kept.content.clone());
            let stored = parse_key(&kept.stored)?;
            if expires >= ends && shelf.now(&stored) == stored {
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
