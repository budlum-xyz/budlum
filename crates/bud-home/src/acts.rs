//! What a person asks of their home, one function a deed.

use crate::bench::word_of;
use crate::home::{kit, Home, Work};
use crate::kept::{write_private, Folder, Given, Heirs, Shared, Taking};
use crate::{no, Did, HomeError};
use bud_circle::circle::New;
use bud_circle::inheritance::{self, wills, Clock, Will, WILL_KIND};
use bud_circle::link;
use bud_circle::nft::{next_state, Handover, Owned};
use bud_circle::recovery;
use bud_circle::report::{self, Report};
use bud_circle::tree::Joiner;
use bud_circle::Circle;
use bud_core::circle_book::{Fate, Id, Row};
use bud_core::content_id::ContentId;
use bud_core::grants::compute_grant_tag;
use bud_core::hash::hash_fields_bytes;
use bud_core::hpke::{HpkeEnvelope, HpkeKeyPair};
use bud_core::link::Link;
use bud_core::qr::matrix::QrMatrix;
use bud_core::qr::optical::read_photo;
use bud_core::qr::png::matrix_to_png;
use bud_core::sealed_volume::Hash;
use bud_core::shown::Shown;
use bud_core::ticket::Ticket;
use bud_core::wallet_data::{DataRoot, GuardianShare};
use bud_lane::deck::suggestion;
use bud_origin::import as edits;
use bud_origin::record::{Place, Record, Source, EDIT_KIND};
use bud_qrv::map::Shelves;
use bud_sync::{is_own, kind_of};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const INVITE_INFO: &[u8] = b"BDLM_HOME_INVITE_V1";
const LETTER_INFO: &[u8] = b"BDLM_HOME_HANDOVER_V1";
/// The record of an NFT this wallet was given: whose it was before.
const GIVEN_KIND: &str = "application/vnd.budlum.handover";
const SHARE_TAG: &[u8] = b"BDLM_HOME_GUARDIAN_V1";
/// The guardians that restore a wallet, when nothing else is said.
const THRESHOLD: u8 = 3;
/// Contents an uploaded film is held against for its lineage.
const MOST_RELATIVES: usize = 8;

pub(crate) fn disk(path: &Path) -> impl FnOnce(std::io::Error) -> HomeError + '_ {
    move |e| HomeError::Disk(path.display().to_string(), e)
}

pub(crate) fn asked(e: impl core::fmt::Display) -> HomeError {
    HomeError::Asked(e.to_string())
}

fn read_file(path: &Path) -> Did<Vec<u8>> {
    std::fs::read(path).map_err(disk(path))
}

/// Draws `bytes` as one code.
///
/// # Errors
///
/// They do not fit into one, or the disk.
pub fn print_code(bytes: &[u8], path: &Path) -> Did<()> {
    let matrix = QrMatrix::encode(bytes).map_err(|_| {
        HomeError::Asked("this is too long for one code: hand over the file".into())
    })?;
    let png = matrix_to_png(&matrix).map_err(|e| HomeError::Asked(format!("{e:?}")))?;
    write_private(path, &png)
}

/// The bytes of a file, or of the code in it when it is a picture.
///
/// # Errors
///
/// The disk, or a picture without a code.
pub fn read_code(path: &Path) -> Did<Vec<u8>> {
    let bytes = read_file(path)?;
    if !bytes.starts_with(b"\x89PNG") {
        return Ok(bytes);
    }
    let mut found = read_photo(&bytes).map_err(asked)?;
    match found.len() {
        1 => Ok(found.remove(0)),
        n => no(format!("{} shows {n} codes and not one", path.display())),
    }
}

/// The file called `name`, as it stands.
pub(crate) fn named(circle: &Circle, name: &str) -> Did<Row> {
    circle
        .files()
        .named()
        .remove(name)
        .cloned()
        .ok_or_else(|| HomeError::Asked(format!("no file is called {name} in {}", circle.called())))
}

/// A file as a list shows it.
#[derive(Debug, Clone, Serialize)]
pub struct Listed {
    /// Its path.
    pub name: String,
    /// Its length.
    pub len: u64,
    /// When it was changed, in seconds.
    pub time: u64,
    /// Whether it waits for a volume.
    pub waits: bool,
}

// ----------------------------------------------------------------- files

/// Puts a file into the circle's open volume. A file of that name gets a new
/// version, and only the difference is stored.
///
/// # Errors
///
/// The disk or the network.
pub fn put(work: &mut Work<'_, '_>, circle: Option<&str>, path: &Path, name: &str) -> Did<Id> {
    let content = read_file(path)?;
    let time = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(work.bench.tick.now, |d| d.as_secs());
    put_bytes(work, circle, (name, kind_of(name), time), content)
}

pub(crate) fn put_bytes(
    work: &mut Work<'_, '_>,
    circle: Option<&str>,
    (name, kind, time): (&str, &str, u64),
    content: Vec<u8>,
) -> Did<Id> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    let over: Vec<Id> = circle
        .files()
        .named()
        .get(name)
        .map(|row| row.version.version)
        .into_iter()
        .chain(
            circle
                .waiting()
                .filter(|v| v.name == name)
                .map(|v| v.version),
        )
        .collect();
    let new = New {
        name: name.to_owned(),
        kind: kind.to_owned(),
        time,
        over,
    };
    let id = kit(&bench, |kit| circle.add(kit, new, content))?;
    bench.save()?;
    Ok(id)
}

/// Closes the circle's open volume and records it.
///
/// # Errors
///
/// The network.
pub fn flush(work: &mut Work<'_, '_>, circle: Option<&str>) -> Did<()> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    kit(&bench, |kit| circle.flush(kit))?;
    Ok(())
}

/// Reads a file, of this circle or given to it.
///
/// # Errors
///
/// The network.
pub fn get(work: &mut Work<'_, '_>, circle: Option<&str>, name: &str) -> Did<Vec<u8>> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    let waits = circle.waiting().find(|v| v.name == name).map(|v| v.version);
    let version = match waits {
        Some(version) => version,
        None => {
            kit(&bench, |kit| circle.sync(kit))?;
            named(circle, name)?.version.version
        }
    };
    let id = *circle.id();
    read_any(work, &id, &version)
}

/// Reads a version whose bytes may lie in another circle of this device.
fn read_any(work: &mut Work<'_, '_>, circle: &Hash, version: &Id) -> Did<Vec<u8>> {
    let bench = work.bench;
    let at = work
        .circles
        .iter()
        .position(|c| c.id() == circle)
        .ok_or_else(|| HomeError::Asked("no such circle".into()))?;
    let (before, rest) = work.circles.split_at_mut(at);
    let Some((one, after)) = rest.split_first_mut() else {
        return no("no such circle");
    };
    let mut others: Vec<&mut Circle> = before.iter_mut().chain(after).collect();
    Ok(kit(&bench, |kit| {
        bud_circle::share::read(kit, one, &mut others, version)
    })?)
}

/// The files of a circle, edits included.
///
/// # Errors
///
/// There is no such circle.
pub fn list(home: &mut Home, name: Option<&str>) -> Did<Vec<Listed>> {
    let circle = home
        .circles
        .iter()
        .find(|c| name.map_or(c.is_personal(), |n| c.called() == n))
        .ok_or_else(|| HomeError::Asked("no such circle".into()))?;
    let shown = |kind: &str| !is_own(kind) || kind == EDIT_KIND;
    let mut all: Vec<Listed> = circle
        .files()
        .named()
        .into_iter()
        .filter(|(_, row)| shown(&row.version.kind))
        .map(|(name, row)| Listed {
            name,
            len: row.version.len,
            time: row.version.time,
            waits: false,
        })
        .collect();
    for v in circle.waiting().filter(|v| shown(&v.kind)) {
        all.retain(|l| l.name != v.name);
        all.push(Listed {
            name: v.name.clone(),
            len: v.len,
            time: v.time,
            waits: true,
        });
    }
    all.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(all)
}

/// What becomes of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fates {
    /// Into the bin, for thirty days.
    Bin,
    /// Back from it.
    Back,
    /// Gone for good.
    Gone,
}

/// Bins a file, brings it back, or deletes it.
///
/// # Errors
///
/// Only who added a file deletes it.
pub fn fate(work: &mut Work<'_, '_>, circle: Option<&str>, name: &str, what: Fates) -> Did<()> {
    let (bench, now) = (work.bench, work.bench.tick.now);
    let circle = work.circle(circle)?;
    kit(&bench, |kit| circle.sync(kit))?;
    if what == Fates::Back {
        bud_sync::folder::restore(circle, name, now)?;
    } else {
        let files = circle.files();
        // Deleting for good takes the whole history of the name along.
        let all: Vec<Id> = files
            .rows()
            .filter(|r| r.version.name == name && !matches!(r.fate, Fate::Gone(_)))
            .map(|r| r.version.version)
            .collect();
        if all.is_empty() {
            return no(format!("no file is called {name}"));
        }
        if what == Fates::Bin {
            circle.bin(&all, now)?;
        } else {
            circle.delete(&all, now)?;
        }
    }
    circle.hurry(now);
    Ok(())
}

/// Holds a folder in a circle: from now on both have the same files.
///
/// # Errors
///
/// The disk or the network.
pub fn sync(work: &mut Work<'_, '_>, circle: Option<&str>, path: Option<PathBuf>) -> Did<Value> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    let id = hex::encode(circle.id());
    let known = bench.kept.borrow().folders.get(&id).cloned();
    let mut folder = match (path, known) {
        (Some(path), Some(known)) if path == known.path => known,
        (Some(path), _) => Folder {
            path: std::fs::canonicalize(&path).map_err(disk(&path))?,
            memory: bud_sync::folder::Memory::default(),
        },
        (None, Some(known)) => known,
        (None, None) => return no("name the folder: `bud sync <folder>`"),
    };
    let done = kit(&bench, |kit| {
        let did = bud_sync::folder::sync(kit, circle, &folder.path, &mut folder.memory);
        // What the run did stays, also when it stopped.
        let flushed = circle.flush(kit);
        (did, flushed)
    });
    bench.kept.borrow_mut().folders.insert(id, folder);
    bench.save()?;
    let (did, flushed) = done;
    let did = did.map_err(asked)?;
    flushed?;
    Ok(json!({
        "sent": did.sent,
        "written": did.written,
        "binned": did.binned,
        "left": did.left,
    }))
}

/// Writes a circle as an ordinary archive.
///
/// # Errors
///
/// The disk or the network.
pub fn export(work: &mut Work<'_, '_>, circle: Option<&str>, out: &Path) -> Did<Value> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    kit(&bench, |kit| circle.sync(kit))?;
    let file = std::fs::File::create_new(out).map_err(disk(out))?;
    let did = kit(&bench, |kit| bud_sync::export::export(kit, circle, file)).map_err(asked)?;
    Ok(json!({ "files": did.files, "versions": did.versions }))
}

/// Takes in another service's archives, or the edit list of another program.
///
/// # Errors
///
/// The disk, the network, or a list whose clips are not all in the circle.
pub fn import(work: &mut Work<'_, '_>, circle: Option<&str>, paths: &[PathBuf]) -> Did<Value> {
    let is_list = |p: &PathBuf| {
        let end = p.extension().map(|e| e.to_ascii_lowercase());
        end.is_some_and(|e| ["edl", "xml", "fcpxml", "otio"].iter().any(|k| e == *k))
    };
    if let [path] = paths {
        if is_list(path) {
            return import_edit(work, circle, path);
        }
    }
    let bench = work.bench;
    let circle = work.circle(circle)?;
    let did = kit(&bench, |kit| bud_sync::import::import(kit, circle, paths)).map_err(asked)?;
    Ok(json!({
        "files": did.files,
        "known": did.known,
        "dated": did.dated,
        "left": did.left,
    }))
}

fn import_edit(work: &mut Work<'_, '_>, name: Option<&str>, path: &Path) -> Did<Value> {
    let list = edits::read(&read_file(path)?).map_err(|e| HomeError::Asked(format!("{e:?}")))?;
    let bench = work.bench;
    let circle = work.circle(name)?;
    kit(&bench, |kit| circle.sync(kit))?;
    let files = circle.files();
    let mut failed = None;
    let record = list.record(|clip| {
        let last = |name: &str| name.rsplit('/').next().unwrap_or(name).to_lowercase();
        let wanted = last(&clip.replace('\\', "/"));
        let row = files.standing().find(|r| last(&r.version.name) == wanted)?;
        let content = kit(&bench, |kit| circle.read(kit, &row.version.version));
        let content = match content {
            Ok(content) => content,
            Err(e) => {
                failed = Some(e);
                return None;
            }
        };
        let film = bud_origin::mp4::read(&content).ok()?;
        Some(edits::Known {
            source: Source {
                content_id: row.version.digest,
                name: row.version.name.clone(),
                place: Place::Own(row.version.version),
                rate: film.video.rate(),
                body: Vec::new(),
            },
            size: film.video.size(),
            frames: u32::try_from(film.video.frames()).ok()?,
            begins: 0,
        })
    });
    if let Some(e) = failed {
        return Err(e.into());
    }
    let record = record.map_err(|e| HomeError::Asked(format!("{e:?}")))?;
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned());
    let called = format!("{}.edit", stem.unwrap_or_else(|| list.name.clone()));
    let now = bench.tick.now;
    put_bytes(work, name, (&called, EDIT_KIND, now), record.encode())?;
    Ok(json!({ "edit": called, "left": list.left }))
}

/// Which second of a video came from which second of which file: from the
/// record of an edit made here, or from the bytes an uploaded video shares
/// with the others.
///
/// # Errors
///
/// The network, or a file that is no video.
pub fn lineage(work: &mut Work<'_, '_>, circle: Option<&str>, name: &str) -> Did<Value> {
    let content = get(work, circle, name)?;
    let bench = work.bench;
    let circle = work.circle(circle)?;
    let files = circle.files();
    let hour = |circle: &Circle, version: &Id| -> Option<u64> {
        let row = files.row(version)?;
        let object = circle.object_of(&row.version)?;
        let mine = bench
            .kept
            .borrow()
            .mine
            .get(&hex::encode(object))
            .cloned()?;
        let receipt = bud_core::lane::Receipt::decode(&mine.receipt?).ok()?;
        Some(receipt.in_network.place)
    };
    if let Ok(record) = Record::decode(&content) {
        let spans: Vec<Value> = record
            .lineage()
            .iter()
            .filter_map(|s| {
                let source = record.sources.get(s.source)?;
                let hour = match &source.place {
                    Place::Own(id) => hour(circle, id),
                    _ => None,
                };
                Some(json!({
                    "from_ms": s.from,
                    "to_ms": s.to,
                    "source": source.name,
                    "source_from_ms": s.source_from,
                    "source_to_ms": s.source_to,
                    "heard": s.heard,
                    "hour": hour,
                }))
            })
            .collect();
        return Ok(json!(spans));
    }
    let film = bud_origin::mp4::read(&content)
        .map_err(|_| HomeError::Asked(format!("{name} is no edit and no video this reads")))?;
    let own = named(circle, name).ok().map(|r| r.version);
    let traces = own.as_ref().map(|v| v.traces.clone()).unwrap_or_default();
    let mut near: Vec<(usize, String, Id)> = files
        .standing()
        .map(|r| &r.version)
        .filter(|v| own.as_ref().is_none_or(|o| o.version != v.version))
        .filter(|v| v.kind.starts_with("video/"))
        .map(|v| {
            let shared = v.traces.iter().filter(|t| traces.contains(t)).count();
            (shared, v.name.clone(), v.version)
        })
        .filter(|(shared, ..)| *shared > 0)
        .collect();
    near.sort_by_key(|a| std::cmp::Reverse(a.0));
    near.truncate(MOST_RELATIVES);
    let mut sources = Vec::new();
    for (_, name, id) in &near {
        let bytes = kit(&bench, |kit| circle.read(kit, id))?;
        if let Ok(film) = bud_origin::mp4::read(&bytes) {
            sources.push((name.clone(), *id, film.video.packets(), bytes));
        }
    }
    let map =
        Shelves::new(sources.iter().map(|s| s.3.as_slice()).collect()).cut(&content, false, &[]);
    // Every stretch the video shares: where it is here, whose, where there.
    let (mut at, mut stretches) = (0u64, Vec::new());
    for copy in &map.copies {
        at = at.saturating_add(copy.fresh);
        if let Some(source) = copy.source.checked_sub(1) {
            stretches.push((at, copy.len, source as usize, copy.at));
        }
        at = at.saturating_add(copy.len);
    }
    let mut spans: Vec<(u64, u64, usize, u64, u64)> = Vec::new();
    for (place, _, ms) in film.video.packets() {
        // A packet is a source's when its middle is: containers write the
        // first bytes of a packet anew.
        let found = stretches.iter().find_map(|(here, len, source, there)| {
            let within = place.checked_sub(*here).filter(|d| d < len)?;
            let packets = &sources.get(*source)?.2;
            let from = there.checked_add(within)?;
            let one = packets.iter().find(|(p, ..)| *p == from)?;
            Some((*source, one.2))
        });
        let Some((source, theirs)) = found else {
            continue;
        };
        match spans.last_mut() {
            Some((_, to, s, _, there))
                if *s == source && ms.saturating_sub(*to) < 200 && theirs >= *there =>
            {
                (*to, *there) = (ms, theirs);
            }
            _ => spans.push((ms, ms, source, theirs, theirs)),
        }
    }
    let rows: Vec<Value> = spans
        .iter()
        .filter_map(|(from, to, source, there, until)| {
            let (name, id, ..) = sources.get(*source)?;
            Some(json!({
                "from_ms": from,
                "to_ms": to,
                "source": name,
                "source_from_ms": there,
                "source_to_ms": until,
                "heard": false,
                "hour": hour(circle, id),
            }))
        })
        .collect();
    Ok(json!(rows))
}

/// The receipt of a file: which hour of the network it existed by.
///
/// # Errors
///
/// Another device brought it, or the hour is not over.
pub fn receipt(work: &mut Work<'_, '_>, circle: Option<&str>, name: &str) -> Did<Shown> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    let version = named(circle, name)?.version.version;
    let (item, object, birth) = kit(&bench, |kit| circle.born(kit, &version))?;
    let (receipt, record) = bench.receipt(&object)?;
    let chain_id = bench.kept.borrow().chain_id;
    Ok(Shown::new(chain_id, (&receipt, &record), (&item, &birth)))
}

// ------------------------------------------------------------------ NFTs

/// Whom an NFT is handed to: a fresh owner, the blind of the state it gets
/// and the key the letter is sealed to.
#[derive(Serialize, Deserialize)]
struct Taker {
    owner: String,
    blind: String,
    receive: String,
}

/// What the giver writes to the one who takes.
#[derive(Serialize, Deserialize)]
struct Letter {
    name: String,
    kind: String,
    time: u64,
    handover: Handover,
}

/// Names a fresh owner to somebody who will hand an NFT over. It is good for
/// one NFT.
///
/// # Errors
///
/// The disk.
pub fn taker(home: &Home) -> Did<Vec<u8>> {
    let seed: Zeroizing<Hash> = Zeroizing::new(rand::random());
    let pair = HpkeKeyPair::from_seed(&*seed).map_err(|e| HomeError::Asked(format!("{e:?}")))?;
    let blind: [u8; 16] = rand::random();
    let mut kept = home.kept.borrow_mut();
    let owner = kept.owners.draw(Ticket::S);
    let id = kept.owners.id(owner).map_err(asked)?;
    kept.taking.push(Taking {
        owner,
        blind,
        seed: *seed,
    });
    home.rooms.save(&kept)?;
    serde_json::to_vec(&Taker {
        owner: hex::encode(id),
        blind: hex::encode(blind),
        receive: hex::encode(pair.public_key()),
    })
    .map_err(asked)
}

/// The record of an NFT that was given to this wallet, by its version.
fn given(circle: &Circle, version: &Id) -> Option<Id> {
    let name = hex::encode(version);
    let files = circle.files();
    let row = files.named().remove(name.as_str())?;
    (row.version.kind == GIVEN_KIND).then_some(row.version.version)
}

/// The NFT of `name` with the volume and the proof of its birth, and every
/// owner up to this wallet.
fn history(
    work: &mut Work<'_, '_>,
    circle: Option<&str>,
    name: &str,
) -> Did<(Row, Handover, Vec<Owned>)> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    kit(&bench, |kit| circle.sync(kit))?;
    let row = named(circle, name)?;
    let version = row.version.version;
    if let Some(record) = given(circle, &version) {
        let bytes = kit(&bench, |kit| circle.read(kit, &record))?;
        let before = Handover::from_bytes(&bytes)?;
        let owners = before.owners.clone();
        return Ok((row, before, owners));
    }
    let (item, volume, proof) = kit(&bench, |kit| circle.born(kit, &version))?;
    let first = (item.owner, item.owner_blind);
    let born = Handover::new(&item, volume, proof, &[], first);
    Ok((row, born, vec![first]))
}

/// The number of the last of `owners` in this wallet.
fn holder(work: &Work<'_, '_>, owners: &[Owned]) -> Did<u64> {
    let last = owners.last().map(|(id, _)| *id);
    let kept = work.bench.kept.borrow();
    let found = kept
        .owners
        .iter()
        .map(|(n, _)| n)
        .find(|n| kept.owners.id(*n).ok() == last);
    found.ok_or_else(|| HomeError::Asked("another device holds this NFT: do it there".into()))
}

/// Hands the NFT of `name` over: writes the next state on the network, which
/// names neither the NFT nor who takes it, and returns the sealed letter that
/// lets the taker check all of it. `None` while the network is not done: the
/// same call goes on.
///
/// The file stays readable here; the NFT is no longer this wallet's.
///
/// # Errors
///
/// The NFT is not this wallet's, its ticket is missing, or the network.
pub fn hand_over(
    work: &mut Work<'_, '_>,
    circle: Option<&str>,
    (name, to): (&str, &[u8]),
) -> Did<Option<Vec<u8>>> {
    let bad = |_| HomeError::Asked("this names nobody who takes an NFT".into());
    let to: Taker = serde_json::from_slice(to).map_err(|_| bad(()))?;
    let mut next: Owned = ([0; 32], [0; 16]);
    hex::decode_to_slice(&to.owner, &mut next.0).map_err(|_| bad(()))?;
    hex::decode_to_slice(&to.blind, &mut next.1).map_err(|_| bad(()))?;
    let receive = hex::decode(&to.receive).map_err(|_| bad(()))?;

    let (row, born, owners) = history(work, circle, name)?;
    let n = holder(work, &owners)?;
    let mut item = born.item().map_err(asked)?;
    // Read first: what cannot be sent is not handed over.
    item.body = get(work, circle, name)?;
    if !work.bench.hand_over(n, &next_state(&item, &next))? {
        return Ok(None);
    }
    let letter = Letter {
        name: row.version.name.clone(),
        kind: row.version.kind.clone(),
        time: row.version.time,
        handover: Handover::new(&item, born.volume, born.proof, &owners, next),
    };
    let letter = Zeroizing::new(serde_json::to_vec(&letter).map_err(asked)?);
    let sealed = HpkeEnvelope::seal(&receive, LETTER_INFO, &next.0, &letter)
        .map_err(|e| HomeError::Asked(format!("{e:?}")))?;
    Ok(Some(sealed.to_bytes()))
}

/// Takes the NFT a letter brings: its birth is checked against the volume on
/// the network and every step against what its owners wrote there. The file
/// goes into the circle with the record of its owners.
///
/// # Errors
///
/// What does not hold; nothing is taken then.
pub fn take_over(work: &mut Work<'_, '_>, circle: Option<&str>, letter: &[u8]) -> Did<String> {
    let bench = work.bench;
    let envelope = HpkeEnvelope::from_bytes(letter)
        .map_err(|_| HomeError::Asked("this is no letter".into()))?;
    let waiting = bench.kept.borrow().taking.clone();
    let mut opened = None;
    for one in &waiting {
        let id = bench.kept.borrow().owners.id(one.owner).map_err(asked)?;
        let pair =
            HpkeKeyPair::from_seed(&one.seed).map_err(|e| HomeError::Asked(format!("{e:?}")))?;
        if let Ok(plain) = pair.open(LETTER_INFO, &id, &envelope) {
            opened = Some((one.owner, (id, one.blind), Zeroizing::new(plain)));
            break;
        }
    }
    let Some((owner, me, plain)) = opened else {
        return no("this letter is for another device");
    };
    let letter: Letter =
        serde_json::from_slice(&plain).map_err(|_| HomeError::Asked("this is no letter".into()))?;
    let meta = bench.meta(&letter.handover.volume)?;
    let mut moves = std::collections::BTreeMap::new();
    for (id, _) in &letter.handover.owners {
        if let Some(state) = bench.moved(id)? {
            moves.insert(*id, state);
        }
    }
    let item = letter
        .handover
        .receive(&meta, &me, |id| moves.get(id).copied())
        .map_err(asked)?;
    let name = letter.name;
    let record = letter.handover.without_content().map_err(asked)?;
    let record = record.to_bytes()?;
    let circle = work.circle(circle)?;
    // Beside a file of that name, never over it: the name is the giver's.
    let new = |name: &str, kind: &str, time| New {
        name: name.to_owned(),
        kind: kind.to_owned(),
        time,
        over: Vec::new(),
    };
    kit(&bench, |kit| {
        let version = circle.add(kit, new(&name, &letter.kind, letter.time), item.body)?;
        let record_name = hex::encode(version);
        circle.add(kit, new(&record_name, GIVEN_KIND, kit.now), record)
    })?;
    bench.kept.borrow_mut().taking.retain(|t| t.owner != owner);
    bench.save()?;
    Ok(name)
}

/// Reports one file: its row, its bytes and the proof that the volume holds
/// it, and nothing else of the volume.
///
/// # Errors
///
/// The network.
pub fn report(
    work: &mut Work<'_, '_>,
    circle: Option<&str>,
    (name, reason): (&str, &str),
) -> Did<Report> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    let version = named(circle, name)?.version.version;
    Ok(kit(&bench, |kit| {
        report::of(kit, circle, &version, reason)
    })?)
}

/// Sends a report to the validators the person chose, each sealed to its
/// key. Returns who took it.
///
/// # Errors
///
/// A validator that answers no sealed questions, or a report too long for
/// one: it is handed over as a file then.
pub fn send_report(work: &Work<'_, '_>, report: &Report, to: &[Hash]) -> Did<Vec<(Hash, String)>> {
    let servers = work.bench.ways.answering().map_err(HomeError::Net)?;
    let params = json!({ "report": report });
    if params.to_string().len() + 1_024 > crate::ways::Ways::longest() {
        return no("the file is too long to be sent: use --out and hand the report over");
    }
    let mut did = Vec::new();
    for address in to {
        let Some(server) = servers.iter().find(|(a, _)| a == address) else {
            did.push((*address, "answers no sealed questions".to_owned()));
            continue;
        };
        let answer = work.bench.ways.at(server, "bud_reportContent", &params);
        did.push((
            *address,
            answer.map_or_else(|e| e, |_| "took it".to_owned()),
        ));
    }
    Ok(did)
}

// ---------------------------------------------------------------- circles

/// What a device that wants in hands over.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Wish {
    /// Its key package, hex.
    package: String,
    /// The key an invitation is sealed to, hex.
    receive: String,
}

/// Asks to be let into a circle: keeps the keys here and returns what the
/// one who invites needs.
///
/// # Errors
///
/// The disk.
pub fn wish(home: &Home) -> Did<Vec<u8>> {
    let joiner = Joiner::new().map_err(bud_circle::CircleError::from)?;
    let seed: Zeroizing<Hash> = Zeroizing::new(rand::random());
    let pair = HpkeKeyPair::from_seed(&*seed).map_err(|e| HomeError::Asked(format!("{e:?}")))?;
    home.rooms.save_joiner(&joiner, &seed)?;
    let wish = Wish {
        package: hex::encode(&joiner.key_package),
        receive: hex::encode(pair.public_key()),
    };
    serde_json::to_vec(&wish).map_err(asked)
}

/// The key package in a wish, and the key an invitation is sealed to.
pub(crate) fn wished(wish: &[u8]) -> Did<(Vec<u8>, Vec<u8>)> {
    let wish: Wish = serde_json::from_slice(wish)
        .map_err(|_| HomeError::Asked("this is not what `bud circle join` wrote".into()))?;
    Ok((
        hex::decode(&wish.package).map_err(asked)?,
        hex::decode(&wish.receive).map_err(asked)?,
    ))
}

/// Lets the device behind `wish` into the circle. With `history` it reads
/// what was there before. The invitation is sealed to that device.
///
/// # Errors
///
/// The network, or a wish that is none.
pub fn invite(
    work: &mut Work<'_, '_>,
    circle: Option<&str>,
    wish: &[u8],
    history: bool,
) -> Did<Vec<u8>> {
    let (package, receive) = wished(wish)?;
    let bench = work.bench;
    let circle = work.circle(circle)?;
    invite_into(&bench, circle, (package, &receive), history)
}

pub(crate) fn invite_into(
    bench: &crate::bench::Bench<'_, '_>,
    circle: &mut Circle,
    (package, receive): (Vec<u8>, &[u8]),
    history: bool,
) -> Did<Vec<u8>> {
    let seen = ContentId::public(&package).digest;
    let invitation = kit(bench, |kit| circle.invite(kit, vec![package], history))?;
    let sealed = HpkeEnvelope::seal(receive, INVITE_INFO, &seen, &invitation)
        .map_err(|e| HomeError::Asked(format!("{e:?}")))?;
    Ok(sealed.to_bytes())
}

/// Enters the circle an invitation leads to.
///
/// # Errors
///
/// The invitation is for another device.
pub fn enter(home: &mut Home, invitation: &[u8]) -> Did<String> {
    let (joiner, seed) = home.rooms.joiner()?;
    let pair = HpkeKeyPair::from_seed(&*seed).map_err(|e| HomeError::Asked(format!("{e:?}")))?;
    let seen = ContentId::public(&joiner.key_package).digest;
    let plain = HpkeEnvelope::from_bytes(invitation)
        .and_then(|e| pair.open(INVITE_INFO, &seen, &e))
        .map(Zeroizing::new)
        .map_err(|_| HomeError::Asked("the invitation is for another device".into()))?;
    let circle = Circle::join(joiner, &plain, home.now)?;
    if home.circles.iter().any(|c| c.id() == circle.id()) {
        return no("this device is in that circle already");
    }
    home.rooms.save_circle(&circle)?;
    home.rooms.joined();
    let called = circle.called().to_owned();
    home.circles.push(circle);
    Ok(called)
}

/// Takes devices out of a circle. What was written before stays readable for
/// them; nothing written after is.
///
/// # Errors
///
/// The network.
pub fn remove(work: &mut Work<'_, '_>, circle: Option<&str>, devices: Vec<u32>) -> Did<()> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    if devices.contains(&circle.device()) {
        return no("a device does not take itself out: use `leave`");
    }
    Ok(kit(&bench, |kit| circle.remove(kit, devices))?)
}

/// Seals again what this device wrote before the last change of the members,
/// so that a device taken out has no key to it. Returns the volumes let go.
///
/// # Errors
///
/// The network.
pub fn seal_again(work: &mut Work<'_, '_>, circle: Option<&str>) -> Did<usize> {
    let bench = work.bench;
    let circle = work.circle(circle)?;
    Ok(kit(&bench, |kit| circle.seal_again(kit))?)
}

/// Leaves a circle: the others take this device out.
///
/// # Errors
///
/// The network.
pub fn leave(work: &mut Work<'_, '_>, name: &str) -> Did<()> {
    let bench = work.bench;
    let circle = work.circle(Some(name))?;
    if circle.is_personal() && circle.devices().len() < 2 {
        return no("the only device of a personal circle does not leave it");
    }
    circle.leave(bench.tick.now);
    let id = *circle.id();
    kit(&bench, |kit| circle.flush(kit))?;
    work.bench.rooms.drop_circle(&id)?;
    work.circles.retain(|c| *c.id() != id);
    Ok(())
}

/// Shares a file with another circle. The owner of its NFT stays the same.
///
/// # Errors
///
/// The network.
pub fn grant(work: &mut Work<'_, '_>, from: Option<&str>, name: &str, to: &str) -> Did<()> {
    let bench = work.bench;
    let (from, to) = work.two(from, to)?;
    let version = named(from, name)?.version.version;
    let there = kit(&bench, |kit| {
        let shared = bud_circle::share::share(kit, from, to, &version)?;
        to.flush(kit)?;
        from.flush(kit)?;
        Ok::<_, HomeError>(shared.version())
    })?;
    bench.kept.borrow_mut().shared.push(Shared {
        name: name.to_owned(),
        from: (*from.id(), version),
        to: (*to.id(), there),
    });
    Ok(())
}

/// Takes a shared file back. Who has read it keeps what they read.
///
/// # Errors
///
/// It was not shared from this device.
pub fn revoke(work: &mut Work<'_, '_>, from: Option<&str>, name: &str, to: &str) -> Did<()> {
    let bench = work.bench;
    let (from, to) = work.two(from, to)?;
    let is = |s: &Shared| s.name == name && s.from.0 == *from.id() && s.to.0 == *to.id();
    let shared = bench.kept.borrow().shared.iter().find(|s| is(s)).cloned();
    let Some(shared) = shared else {
        return no(format!(
            "this device did not share {name} with {}",
            to.called()
        ));
    };
    bench.kept.borrow_mut().shared.retain(|s| !is(s));
    kit(&bench, |kit| {
        bud_circle::share::unshare(kit, from, to, &shared.from.1, &shared.to.1)?;
        to.flush(kit)?;
        from.flush(kit)
    })?;
    Ok(())
}

// ------------------------------------------------------------------ links

/// Gives one file to somebody without a wallet: the path of the link, to be
/// put behind a gateway's address.
///
/// # Errors
///
/// The network, or a file longer than a volume.
pub fn link(
    work: &mut Work<'_, '_>,
    circle: Option<&str>,
    (name, passphrase, days): (&str, &str, Option<u64>),
) -> Did<String> {
    let content = get(work, circle, name)?;
    let bench = work.bench;
    let until = days.map_or(0, |d| {
        bench.tick.now.saturating_add(d.saturating_mul(86_400))
    });
    let link = Link::new(!passphrase.is_empty(), until);
    let file = link::Given {
        name: name.rsplit('/').next().unwrap_or(name).to_owned(),
        kind: kind_of(name).to_owned(),
        content,
    };
    let standing = kit(&bench, |kit| link::write(kit, &link, &file, passphrase))?;
    bench.kept.borrow_mut().links.push(Given {
        name: name.to_owned(),
        object: standing.object,
        until,
    });
    bench.save()?;
    Ok(link.path())
}

/// Takes the links of a file back: their volumes leave the network.
///
/// # Errors
///
/// The network.
pub fn unlink(work: &Work<'_, '_>, name: &str) -> Did<usize> {
    let links: Vec<Given> = {
        let kept = work.bench.kept.borrow();
        let of = kept.links.iter().filter(|l| l.name == name);
        of.cloned().collect()
    };
    if links.is_empty() {
        return no(format!("no link was given to {name}"));
    }
    let mut closed = 0;
    for link in links {
        if work.bench.delete(&link.object)? {
            let mut kept = work.bench.kept.borrow_mut();
            kept.links.retain(|l| l.object != link.object);
            closed += 1;
        }
    }
    Ok(closed)
}

// ---------------------------------------------------------------- tickets

/// The ticket a person names.
///
/// # Errors
///
/// None is called that.
pub fn ticket(word: &str) -> Did<Ticket> {
    Ticket::ALL
        .into_iter()
        .find(|t| word_of(*t) == word.to_ascii_lowercase())
        .ok_or_else(|| {
            let all: Vec<&str> = Ticket::ALL.into_iter().map(word_of).collect();
            HomeError::Asked(format!("tickets are {}", all.join(", ")))
        })
}

fn order(work: &Work<'_, '_>, (class, points): (Ticket, &[u8])) -> Did<Value> {
    let answer = work
        .bench
        .ways
        .call("bud_ticketSeason", &json!({}))
        .map_err(HomeError::Net)?;
    let price = answer
        .get("classes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|c| c.get("class").and_then(Value::as_u64) == Some(u64::from(class.class())))
        .and_then(|c| c.get("price_atoms")?.as_u64());
    let Some(price) = price else {
        work.bench.kept.borrow_mut().deck.not_bought();
        return no("the network sells no such ticket now");
    };
    let count = points.len() as u64 / 48;
    // A twentieth more, for a price that moves while the purchase travels.
    let most = u128::from(price) * u128::from(count) * 21 / 20;
    Ok(json!({
        "season": work.bench.tick.season,
        "class": class.class(),
        "blinded": hex::encode(points),
        "count": count,
        "most_atoms": u64::try_from(most).unwrap_or(u64::MAX),
    }))
}

/// Draws tickets for the wallet to buy. The wallet and the board see points
/// and none of the owners in them.
///
/// # Errors
///
/// The season has no board, or a count nobody sells.
pub fn ask_tickets(work: &Work<'_, '_>, class: Ticket, count: usize) -> Did<Value> {
    if !work.bench.sells()? {
        return no("this season's board does not sign yet: try again in a few hours");
    }
    let season = work.bench.tick.season;
    let points = {
        let mut kept = work.bench.kept.borrow_mut();
        let kept = &mut *kept;
        kept.deck
            .ask(&mut kept.owners, class, season, count)
            .map_err(asked)?
    };
    order(work, (class, &points))
}

/// Draws the ticket the NFT of `name` is handed over with; null when it is in
/// hand already.
///
/// # Errors
///
/// The NFT is another wallet's, or the network.
pub fn ask_holder(work: &mut Work<'_, '_>, circle: Option<&str>, name: &str) -> Did<Value> {
    let (_, _, owners) = history(work, circle, name)?;
    let n = holder(work, &owners)?;
    let season = work.bench.tick.season;
    let points = {
        let mut kept = work.bench.kept.borrow_mut();
        let kept = &mut *kept;
        if kept.deck.holds(n) {
            return Ok(Value::Null);
        }
        kept.deck
            .ask_holder(&mut kept.owners, season, n)
            .map_err(asked)?
    };
    order(work, (Ticket::S, &points))
}

/// Draws the tickets for the volumes that end soon, one class at a time;
/// null when none is missing.
///
/// # Errors
///
/// The network.
pub fn ask_renewals(work: &mut Work<'_, '_>) -> Did<Value> {
    let ending = work.round()?.to_renew;
    let wanting = work.bench.wanting(&ending)?;
    let mut wanting: Vec<_> = {
        let kept = work.bench.kept.borrow();
        let missing = |(_, (n, periods)): &(Ticket, (u64, u16))| !kept.deck.renews(*n, *periods);
        wanting.into_iter().filter(missing).collect()
    };
    wanting.sort_unstable();
    let Some((class, _)) = wanting.first().copied() else {
        return Ok(Value::Null);
    };
    let some: Vec<(u64, u16)> = wanting
        .into_iter()
        .filter(|(c, _)| *c == class)
        .map(|(_, one)| one)
        .take(64)
        .collect();
    let season = work.bench.tick.season;
    let points = {
        let mut kept = work.bench.kept.borrow_mut();
        let kept = &mut *kept;
        kept.deck
            .ask_renewals(&mut kept.owners, (class, season), &some)
            .map_err(asked)?
    };
    order(work, (class, &points))
}

/// The wallet bought what was asked for, under this id; or it did not.
pub fn bought(home: &Home, id: Option<Hash>) {
    let mut kept = home.kept.borrow_mut();
    match id {
        Some(id) => kept.deck.bought(id),
        None => kept.deck.not_bought(),
    }
}

/// The tickets in hand, and what last month's use suggests to buy.
#[must_use]
pub fn tickets(home: &Home) -> Value {
    let kept = home.kept.borrow();
    let left: serde_json::Map<String, Value> = Ticket::ALL
        .into_iter()
        .map(|t| (word_of(t).to_owned(), json!(kept.deck.left(t))))
        .collect();
    let bytes = kept.hours.bytes_since(0);
    let advice: Vec<Value> = suggestion(bytes)
        .into_iter()
        .map(|(t, count)| json!({ "ticket": word_of(t), "count": count.max(16) }))
        .collect();
    json!({
        "in_hand": left,
        "waiting": kept.deck.waiting().count(),
        "sent_last_month": bytes,
        "suggested": advice,
    })
}

// --------------------------------------------------- guardians and heirs

fn share_digest(share: &[u8]) -> Hash {
    hash_fields_bytes(&[SHARE_TAG, share])
}

/// Gives every guardian of the new list a share of the Data Root. The files
/// are for them alone; this device keeps their digests.
///
/// # Errors
///
/// Fewer guardians than it takes to restore, or the disk.
pub fn guardians(
    home: &Home,
    root: &DataRoot,
    (add, remove): (&[String], &[String]),
    out: &Path,
) -> Did<Vec<PathBuf>> {
    let mut kept = home.kept.borrow_mut();
    for name in remove {
        if kept.guardians.names.remove(name).is_none() {
            return no(format!("{name} is no guardian"));
        }
    }
    let mut names: Vec<String> = kept.guardians.names.keys().cloned().collect();
    for name in add {
        let plain = name
            .chars()
            .all(|c| c.is_alphanumeric() || "-_ ".contains(c));
        if name.trim().is_empty() || !plain || names.contains(name) {
            return no(format!("{name} is a guardian already, or no name"));
        }
        names.push(name.clone());
    }
    let threshold = THRESHOLD;
    let count = u8::try_from(names.len()).unwrap_or(u8::MAX);
    if count < threshold {
        return no(format!(
            "it takes {threshold} guardians to restore: name at least so many, better five"
        ));
    }
    let shares = root
        .guardian_shares(threshold, count, &mut |bytes| rand::fill(bytes))
        .map_err(asked)?;
    std::fs::create_dir_all(out).map_err(disk(out))?;
    let mut files = Vec::new();
    kept.guardians.threshold = threshold;
    kept.guardians.names.clear();
    for (name, share) in names.iter().zip(&shares) {
        let bytes = Zeroizing::new(share.to_bytes());
        let path = out.join(format!("{name}.png"));
        print_code(&*bytes, &path)?;
        files.push(path);
        kept.guardians
            .names
            .insert(name.clone(), (home.now, share_digest(&*bytes)));
    }
    drop(kept);
    home.save()?;
    Ok(files)
}

/// Tries one guardian: whether the share they show is the one they got.
///
/// # Errors
///
/// It is not.
pub fn test_guardian(home: &Home, name: &str, share: &Path) -> Did<()> {
    let shown = share_digest(&Zeroizing::new(read_code(share)?));
    let mut kept = home.kept.borrow_mut();
    let Some((when, known)) = kept.guardians.names.get_mut(name) else {
        return no(format!("{name} is no guardian"));
    };
    if shown != *known {
        return no(format!("this is not the share {name} was given last"));
    }
    *when = home.now;
    drop(kept);
    home.save()
}

/// The Data Root out of the shares guardians brought.
///
/// # Errors
///
/// Too few, or of different roots.
pub fn from_guardians(shares: &[PathBuf]) -> Did<DataRoot> {
    let shares: Vec<GuardianShare> = shares
        .iter()
        .map(|p| GuardianShare::from_bytes(&read_code(p)?).map_err(asked))
        .collect::<Did<_>>()?;
    DataRoot::recover(&shares).map_err(asked)
}

/// Brings every circle back from the recovery box.
///
/// # Errors
///
/// The network.
pub fn restore(work: &mut Work<'_, '_>, root: &DataRoot) -> Did<Vec<String>> {
    let bench = work.bench;
    let found = kit(&bench, |kit| recovery::restore(kit, root))?;
    let mut names = Vec::new();
    for (id, keys) in found {
        if work.circles.iter().any(|c| *c.id() == id) {
            continue;
        }
        let Some(mut circle) = Circle::recovered(keys, bench.tick.now) else {
            continue;
        };
        kit(&bench, |kit| circle.sync(kit))?;
        names.push(circle.called().to_owned());
        work.circles.push(circle);
    }
    Ok(names)
}

/// Names the circle that inherits, and how long the silence is.
///
/// # Errors
///
/// No such circle, or a silence no board keeps.
pub fn set_heirs(work: &mut Work<'_, '_>, circle: &str, silence_days: u64) -> Did<()> {
    if !(inheritance::EVERY_DAYS..=inheritance::LONGEST_SILENCE).contains(&silence_days) {
        return no(format!(
            "the silence is of {} to {} days",
            inheritance::EVERY_DAYS,
            inheritance::LONGEST_SILENCE
        ));
    }
    let circle = work.circle(Some(circle))?;
    if circle.is_personal() {
        return no("heirs are a circle of others");
    }
    let id = *circle.id();
    let mut kept = work.bench.kept.borrow_mut();
    let grant = kept.heirs.as_ref().and_then(|h| h.grant);
    kept.heirs = Some(Heirs {
        circle: id,
        silence_days,
        written: 0,
        grant,
        next: None,
    });
    Ok(())
}

/// Writes this month's will into the heirs' circle and returns the grant the
/// wallet signs, with the one it takes back. `nft` is any object of the
/// wallet's account.
///
/// # Errors
///
/// No heirs are named, or the network has no board.
pub fn will(work: &mut Work<'_, '_>, nft: &Hash) -> Did<Value> {
    let bench = work.bench;
    let Some(heirs) = bench.kept.borrow().heirs.clone() else {
        return no("name the circle that inherits: `bud heirs set <circle>`");
    };
    let nonce: Hash = rand::random();
    let members = board(work, &compute_grant_tag(nft, &nonce))?;
    let keys: Vec<_> = work
        .circles
        .iter()
        .filter(|c| *c.id() != heirs.circle)
        .flat_map(Circle::epoch_keys)
        .collect();
    let clock = Clock {
        epoch: bench.tick.epoch,
        per_day: bench.tick.per_day,
    };
    let (will, grant) =
        inheritance::write(&keys, (nft, &nonce), &members, heirs.silence_days, clock)
            .map_err(asked)?;
    let body = serde_json::to_vec(&will).map_err(asked)?;
    let circle = work
        .circles
        .iter_mut()
        .find(|c| *c.id() == heirs.circle)
        .ok_or_else(|| HomeError::Asked("this device is not in the heirs' circle".into()))?;
    let device = circle.device();
    let old: Vec<Id> = {
        let files = circle.files();
        wills(circle)
            .into_iter()
            .filter(|id| files.row(id).is_some_and(|r| r.device == device))
            .collect()
    };
    let new = New {
        name: "will".into(),
        kind: WILL_KIND.into(),
        time: bench.tick.now,
        over: Vec::new(),
    };
    kit(&bench, |kit| {
        circle.add(kit, new, body)?;
        circle.flush(kit)?;
        // The old one goes once the new one lies there.
        if !old.is_empty() {
            circle.delete(&old, kit.now)?;
        }
        Ok::<_, HomeError>(())
    })?;
    let mut kept = bench.kept.borrow_mut();
    if let Some(heirs) = &mut kept.heirs {
        heirs.next = Some((grant.row.grant_tag, *grant.revoke));
    }
    Ok(json!({
        "nft": hex::encode(nft),
        "nonce": hex::encode(grant.nonce),
        "row": grant.row,
        "capsule": hex::encode(&grant.capsule),
        "take_back": heirs.grant.map(|(tag, secret)| json!({
            "tag": hex::encode(tag),
            "secret": hex::encode(secret),
        })),
    }))
}

/// The wallet put the new will in force.
pub fn willed(home: &Home) {
    let mut kept = home.kept.borrow_mut();
    if let Some(heirs) = &mut kept.heirs {
        if let Some(next) = heirs.next.take() {
            (heirs.grant, heirs.written) = (Some(next), home.now);
        }
    }
}

fn board(work: &Work<'_, '_>, tag: &Hash) -> Did<Vec<(Hash, Vec<u8>)>> {
    let answer = work
        .bench
        .ways
        .call(
            "bud_storageGetBoard",
            &json!({ "grant_tag": hex::encode(tag) }),
        )
        .map_err(HomeError::Net)?;
    let read = |one: &Value| {
        let mut member = [0; 32];
        hex::decode_to_slice(one.get("member")?.as_str()?, &mut member).ok()?;
        Some((member, hex::decode(one.get("kem_public")?.as_str()?).ok()?))
    };
    let members: Vec<_> = answer
        .get("members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(read)
        .collect();
    if members.is_empty() {
        return no("the network has no Key Release Board yet");
    }
    Ok(members)
}

/// Opens the newest will in the heirs' circle, once its silence is over, and
/// takes the circles in it over.
///
/// # Errors
///
/// It is too early, too few members answer, or there is no will.
pub fn inherit(work: &mut Work<'_, '_>, circle: &str) -> Did<Vec<String>> {
    let bench = work.bench;
    let circle = work.circle(Some(circle))?;
    kit(&bench, |kit| circle.sync(kit))?;
    let Some(newest) = wills(circle).first().copied() else {
        return no("no will lies in this circle");
    };
    let bytes = kit(&bench, |kit| circle.read(kit, &newest))?;
    let will: Will = serde_json::from_slice(&bytes)
        .map_err(|_| HomeError::Asked("the will cannot be read".into()))?;
    if bench.tick.epoch < u64::from(will.opens_at_epoch) {
        let left = u64::from(will.opens_at_epoch).saturating_sub(bench.tick.epoch);
        let days = left.div_ceil(bench.tick.per_day.max(1));
        return no(format!(
            "the will opens in {days} days, if nothing is heard until then"
        ));
    }
    let ephemeral = HpkeKeyPair::generate();
    let servers = bench.ways.answering().map_err(HomeError::Net)?.to_vec();
    let mut released = Vec::new();
    for (member, _) in board(work, &will.tag)? {
        let Some(server) = servers.iter().find(|(a, _)| *a == member) else {
            continue;
        };
        let asked = json!({
            "tag": hex::encode(will.tag),
            "capsule": will.capsule(),
            "ephemeral": hex::encode(ephemeral.public_key()),
        });
        let share = bench
            .ways
            .at(server, "bud_boardRelease", &asked)
            .ok()
            .and_then(|a| hex::decode(a.get("share")?.as_str()?).ok());
        released.extend(share.map(|s| (member, s)));
    }
    let found = will.open(&ephemeral, &released).map_err(asked)?;
    let mut names = Vec::new();
    for keys in found.into_values() {
        let Some(mut circle) = Circle::recovered(keys, bench.tick.now) else {
            continue;
        };
        if work.circles.iter().any(|c| c.id() == circle.id()) {
            continue;
        }
        kit(&bench, |kit| circle.sync(kit))?;
        names.push(circle.called().to_owned());
        work.circles.push(circle);
    }
    Ok(names)
}
