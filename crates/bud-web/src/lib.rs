//! The QR video machine for a page.
//!
//! The page and the machine share numbered buffers: the page asks for
//! [`room`], fills it and calls one of the verbs. Long work is cut into jobs
//! that hold everything they need: one worker keeps the desk and hands the
//! jobs out, any number of others only [`work`].

use bud_qrv::colour::Line;
use bud_qrv::found::{self, LeftBehind};
use bud_qrv::machine::{
    self, Blind, Geometry, Haste, Number, Scene, Setup, Watch, Written, SCENE_BYTES,
};
use bud_qrv::map::{traces, Traces};
use bud_qrv::qr::Layouts;
use bud_qrv::unpack::{self, Closing, Look, Pieces, Shown};
use bud_qrv::video::{
    self, content_frames, draw as draw_all, job, name, scene_frame, video_root, Care, Object, Plan,
    Play, Read, Search, VideoError, Writing, MOST_REFERENCES,
};
use bud_qrv::{gif, text};
use sha2::{Digest, Sha256};
use std::cell::RefCell;

const CONTENT: usize = 0;
const OBJECT: usize = 1;
const FILM: usize = 2;
const TEXT: usize = 3;
const PICTURE: usize = 4;
const HASH: usize = 5;
const WHY: usize = 6;
const JOB: usize = 7;
const ANSWER: usize = 8;
const MISSED: usize = 9;
const SLOTS: usize = 10;

/// A content that stands in B.U.D. already. One that left the archive has no
/// bytes and no root.
#[derive(Default)]
struct Known {
    bytes: Vec<u8>,
    root: [u8; 32],
    /// What it looks like, when it is a picture.
    look: Option<Look>,
}

#[derive(Default)]
struct Desk {
    buffers: [Vec<u8>; SLOTS],
    archive: Vec<Known>,
    /// The most bytes the archive holds here; 0 for no bound.
    most: usize,
    traces: Traces,
    /// The contents of the archive this one is laid beside.
    near: Vec<usize>,
    search: Option<Search>,
    shown: Vec<Option<Shown>>,
    plan: Option<Plan>,
    written: Vec<Written>,
    /// Of every lane: the bits it missed.
    wrong: Vec<Vec<u8>>,
    object: Option<Object>,
    play: Option<Play>,
    /// The originals its photographs are copies of.
    originals: Vec<(u32, Vec<u8>)>,
    read: Vec<Read>,
    /// The bytes the content video shows; none when it shows CONTENT itself.
    video: Option<Vec<u8>>,
    /// The packed places of it that are packed again.
    packed: Vec<Option<Vec<u8>>>,
    /// The place that is in pieces now, and the finished ones.
    pieces: Option<Pieces>,
    done: Vec<Vec<u8>>,
    seen: Vec<Vec<u8>>,
    /// Of every byte of the stream: the bits the machine missed.
    missed: Vec<u8>,
    /// Of every scene of the stream: no machine read it.
    straight: Vec<bool>,
    /// Where the symbols of the difference video lie in OBJECT.
    cuts: Vec<(usize, usize)>,
    /// The payloads read from a film.
    film: Vec<Vec<u8>>,
    expected: u32,
    layouts: Layouts,
}

thread_local! {
    static DESK: RefCell<Desk> = RefCell::new(Desk::default());
}

impl Desk {
    fn shows(&self) -> &[u8] {
        self.video.as_deref().unwrap_or(&self.buffers[CONTENT])
    }

    fn originals(&self) -> Vec<(u32, &[u8])> {
        self.originals
            .iter()
            .map(|o| (o.0, o.1.as_slice()))
            .collect()
    }

    /// Photographs of the content that are written from their originals.
    fn copies(&self) -> usize {
        let mut names = Vec::new();
        if let Some(c) = Closing::new(self.shows(), &[]) {
            (0..c.count())
                .filter_map(|k| c.place(k))
                .for_each(|p| p.names(&mut names));
        }
        names.len()
    }

    /// Keep the object: its bytes stand in OBJECT and nowhere else.
    fn hold(&mut self, mut object: Object) {
        self.cuts = object.cuts();
        self.straight = vec![true; (object.fresh() as usize).div_ceil(SCENE_BYTES)];
        if let Writing::Difference { parts, .. } = &object.writing {
            let mut at = 0;
            for p in parts {
                let end = (at + p.len.div_ceil(SCENE_BYTES)).min(self.straight.len());
                self.straight[at..end].fill(p.lane.is_none());
                at = end;
            }
        }
        self.buffers[OBJECT] = object.to_bytes();
        object.bytes = Vec::new();
        self.object = Some(object);
    }

    fn payload(&self, i: usize) -> Option<Vec<u8>> {
        let &(a, b) = self.cuts.get(i)?;
        let body = self.buffers[OBJECT].get(a..b)?;
        Some(video::difference_frame(
            body,
            i as u64,
            self.cuts.len() as u64,
        ))
    }
}

fn with<T>(f: impl FnOnce(&mut Desk) -> T) -> T {
    DESK.with(|d| f(&mut d.borrow_mut()))
}

fn say(d: &mut Desk, why: &str) -> i32 {
    d.buffers[WHY] = why.as_bytes().to_vec();
    -1
}

fn answer(d: &mut Desk, r: Result<usize, VideoError>) -> i32 {
    match r {
        Ok(n) => i32::try_from(n).unwrap_or(i32::MAX),
        Err(e) => say(d, &e.to_string()),
    }
}

#[link(wasm_import_module = "page")]
extern "C" {
    /// Scene `index` of the job was read: `weight` bytes as a difference,
    /// `missed` of its bits wrong. A one asks for its pictures.
    fn scene(index: u32, weight: u32, missed: u32, len: u32) -> u32;
    /// The scene, its missed modules and its difference as symbols.
    fn show(side: u32, whole: *const u8, missed: *const u8, small: u32, difference: *const u8);
    /// `bytes` more were read.
    fn passed(bytes: u32);
}

/// Sends the scenes of a job to the page while the machine works.
#[derive(Default)]
struct Page {
    layouts: Layouts,
    missed: Vec<u8>,
}

impl Watch for Page {
    fn scene(&mut self, s: Scene<'_>) {
        let wrong = s.missed.iter().map(|m| m.count_ones()).sum();
        self.missed.extend_from_slice(s.missed);
        // SAFETY: the page takes numbers and gives one back.
        let wanted = unsafe {
            scene(
                s.index as u32,
                s.difference.len() as u32,
                wrong,
                s.content.len() as u32,
            )
        };
        if wanted == 0 {
            return;
        }
        let index = s.index as u64;
        let mut draw = |scene: &[u8]| self.layouts.draw(&scene_frame(scene, index, index + 1));
        let drawn = (|| {
            let whole = draw(s.content)?;
            let zero = draw(&vec![0; s.missed.len()])?;
            let mut missed = draw(s.missed)?;
            for (m, z) in missed.modules.iter_mut().zip(&zero.modules) {
                *m ^= z;
            }
            Ok::<_, bud_qrv::qr::QrError>((whole, missed, draw(s.difference)?))
        })();
        if let Ok((whole, missed, small)) = drawn {
            // SAFETY: the page copies the modules before it returns.
            unsafe {
                show(
                    whole.side as u32,
                    whole.modules.as_ptr(),
                    missed.modules.as_ptr(),
                    small.side as u32,
                    small.modules.as_ptr(),
                );
            }
        }
    }

    fn passed(&mut self, bytes: usize) {
        // SAFETY: the page takes a number.
        unsafe { self::passed(bytes as u32) };
    }
}

// --- buffers ------------------------------------------------------------

/// Make buffer `slot` `len` bytes long and say where it is.
#[no_mangle]
pub extern "C" fn room(slot: u32, len: u32) -> *const u8 {
    with(|d| {
        let b = &mut d.buffers[slot as usize % SLOTS];
        *b = vec![0; len as usize];
        b.as_ptr()
    })
}

/// Where buffer `slot` is.
#[no_mangle]
pub extern "C" fn at(slot: u32) -> *const u8 {
    with(|d| d.buffers[slot as usize % SLOTS].as_ptr())
}

/// How long buffer `slot` is.
#[no_mangle]
pub extern "C" fn size(slot: u32) -> u32 {
    with(|d| d.buffers[slot as usize % SLOTS].len() as u32)
}

/// SHA-256 of buffer `slot`, into HASH.
#[no_mangle]
pub extern "C" fn hash(slot: u32) {
    with(|d| d.buffers[HASH] = Sha256::digest(&d.buffers[slot as usize % SLOTS]).to_vec());
}

/// Do the job in JOB; the answer goes to ANSWER, the bits the machine missed
/// to MISSED.
#[no_mangle]
pub extern "C" fn work() -> i32 {
    let job = with(|d| std::mem::take(&mut d.buffers[JOB]));
    let mut page = Page::default();
    let done = job::work(&job, &mut page);
    with(|d| {
        let n = done.map(|a| {
            d.buffers[ANSWER] = a;
            d.buffers[MISSED] = page.missed;
            d.buffers[ANSWER].len()
        });
        answer(d, n)
    })
}

/// Write and read a little of everything: a browser compiles the machine
/// well only after it has run a while, and the first content should not wait
/// for that.
#[no_mangle]
pub extern "C" fn warm() -> u32 {
    let text: Vec<u8> = (0..12_000u32)
        .flat_map(|i| (i * i % 977).to_le_bytes())
        .collect();
    let number = Geometry::Number(Number {
        row: 300,
        width: 1,
        channels: 3,
        swap: false,
        signed: false,
        offset: 0,
        phase: 0,
    });
    let mut same = 0;
    for geometry in [Geometry::Text, number] {
        let setup = Setup {
            geometry,
            haste: Haste::Some,
            near: &[],
            turns: &[],
        };
        let Ok(w) = machine::write(&text, &[text.len()], setup, &mut Blind) else {
            continue;
        };
        let parts = [(text.len(), w.bytes.len())];
        let back = machine::read(&w.bytes, &parts, setup, &mut Blind);
        same += u32::from(back.is_ok_and(|b| b.0 == text));
    }
    same
}

// --- the archive --------------------------------------------------------

/// Bound the archive: past `bytes` the oldest content leaves first.
#[no_mangle]
pub extern "C" fn most(bytes: f64) {
    with(|d| d.most = bytes as usize);
}

/// Whether content `k` still stands in the archive.
#[no_mangle]
pub extern "C" fn stands(k: u32) -> u32 {
    with(|d| {
        u32::from(
            d.archive
                .get(k as usize)
                .is_some_and(|k| !k.bytes.is_empty()),
        )
    })
}

/// Put CONTENT into the archive: from now on it stands in B.U.D. Returns its
/// place, the old one when it is there already.
#[no_mangle]
pub extern "C" fn keep() -> u32 {
    with(|d| {
        let root = video_root(&d.buffers[CONTENT]);
        if let Some(at) = d.archive.iter().position(|k| k.root == root) {
            return at as u32;
        }
        let bytes = d.buffers[CONTENT].clone();
        let at = d.archive.len() as u32;
        // Inside a package stands what its parts are.
        let mut left = traces(&bytes);
        let shelf = unpack::shelf(&bytes);
        if shelf != bytes {
            left.extend(traces(&shelf));
        }
        d.traces.add(at, &left);
        let look = unpack::look(&bytes);
        d.archive.push(Known { bytes, root, look });
        let mut held: usize = d.archive.iter().map(|k| k.bytes.len()).sum();
        let (old, most) = (d.archive.len() - 1, d.most);
        for k in &mut d.archive[..old] {
            if most == 0 || held <= most {
                break;
            }
            held -= k.bytes.len();
            *k = Known::default();
        }
        at
    })
}

/// Bytes the archive holds.
#[no_mangle]
pub extern "C" fn archive() -> f64 {
    with(|d| d.archive.iter().map(|k| k.bytes.len()).sum::<usize>() as f64)
}

/// Forget the archive.
#[no_mangle]
pub extern "C" fn clear() {
    with(|d| {
        d.archive.clear();
        d.traces = Traces::default();
        d.near.clear();
    });
}

/// Bytes the contents one is laid beside may take together: four times its
/// own, and always this many.
const BESIDE: usize = 64 << 20;

/// Look for the contents of the archive nearest to CONTENT. Returns how many
/// there are.
#[no_mangle]
pub extern "C" fn nearest() -> u32 {
    with(|d| {
        let content = &d.buffers[CONTENT];
        let root = video_root(content);
        d.near = if let Some(at) = d.archive.iter().position(|k| k.root == root) {
            vec![at]
        } else if d.archive.is_empty() {
            Vec::new()
        } else {
            let mut near = d.traces.nearest(content);
            let shelf = unpack::shelf(content);
            if &shelf != content {
                near.extend(d.traces.nearest(&shelf));
            }
            // And of a photograph what it may be a copy of.
            let known: Vec<Option<Look>> = d.archive.iter().map(|k| k.look).collect();
            if known.iter().any(Option::is_some) {
                for look in unpack::looks(content, MOST_REFERENCES) {
                    let original = unpack::nearest_look(&look, &known);
                    if let Some(k) = original.map(|o| o.0 as u32).filter(|k| !near.contains(k)) {
                        near.insert(0, k);
                    }
                }
            }
            let mut left = BESIDE.max(4 * content.len());
            let mut out: Vec<usize> = Vec::new();
            for n in near.into_iter().map(|n| n as usize) {
                let len = d.archive[n].bytes.len();
                if len > 0 && len <= left && out.len() < MOST_REFERENCES && !out.contains(&n) {
                    left -= len;
                    out.push(n);
                }
            }
            out
        };
        d.near.len() as u32
    })
}

/// Lay CONTENT beside every content of the archive, in the order the command
/// line and the phone lay it, so all three write the same video. Returns how
/// many there are.
#[no_mangle]
pub extern "C" fn beside_all() -> u32 {
    with(|d| {
        let known: Vec<&[u8]> = d.archive.iter().map(|k| k.bytes.as_slice()).collect();
        d.near = found::order(&d.buffers[CONTENT], &known);
        d.near.len() as u32
    })
}

/// What CONTENT leaves to be found by, into ANSWER: its traces and looks as
/// `bud_storageFindBase` takes them.
#[no_mangle]
pub extern "C" fn leave() -> u32 {
    with(|d| {
        let left = LeftBehind::of(&d.buffers[CONTENT]);
        let quoted = |all: Vec<String>| {
            let all: Vec<String> = all.iter().map(|t| format!("\"{t}\"")).collect();
            all.join(",")
        };
        d.buffers[ANSWER] = format!(
            "{{\"traces\":[{}],\"looks\":[{}]}}",
            quoted(left.traces()),
            quoted(left.looks())
        )
        .into_bytes();
        d.buffers[ANSWER].len() as u32
    })
}

fn beside<'a>(archive: &'a [Known], near: &[usize]) -> Vec<&'a [u8]> {
    near.iter().map(|k| archive[*k].bytes.as_slice()).collect()
}

/// The place in the archive of reference `k` of the object, -1 for none.
#[no_mangle]
pub extern "C" fn reference(k: u32) -> i32 {
    with(|d| {
        let named = d.object.as_ref().and_then(|o| o.references.get(k as usize));
        let at = named.and_then(|n| d.archive.iter().position(|a| name(&a.root) == *n));
        at.map_or(-1, |a| a as i32)
    })
}

// --- content to QR video ------------------------------------------------

/// Look at CONTENT: which packed places it has. Photographs are opened up to
/// `photos` bytes together. `how` is 1 for a content that stays closed and 2
/// for one whose opened places are each proved at once; else the page proves
/// the whole. Returns how many places are to be opened.
#[no_mangle]
pub extern "C" fn search(photos: u32, how: u32) -> u32 {
    with(|d| {
        let care = Care {
            photos: photos as usize,
            closed: how == 1,
            checked: how == 2,
            threads: 1,
        };
        let looks: Vec<Option<Look>> = d.near.iter().map(|k| d.archive[*k].look).collect();
        let near = beside(&d.archive, &d.near);
        let search = Search::beside(&d.buffers[CONTENT], &near, Some(&looks), care);
        let count = search.spots.len();
        d.shown = vec![None; count];
        d.search = Some(search);
        count as u32
    })
}

/// The job of opening place `k`, into JOB.
#[no_mangle]
pub extern "C" fn spot(k: u32) {
    with(|d| {
        if let Some(s) = &d.search {
            let near = beside(&d.archive, &d.near);
            d.buffers[JOB] = job::to_open(s, &d.buffers[CONTENT], &near, k as usize);
        }
    });
}

/// Take the answer in ANSWER for place `k`.
#[no_mangle]
pub extern "C" fn spot_done(k: u32) {
    with(|d| {
        let shown = job::opened(&d.buffers[ANSWER]).unwrap_or(None);
        if let Some(s) = d.shown.get_mut(k as usize) {
            *s = shown;
        }
    });
}

impl Desk {
    fn cut(&mut self, pieces: Option<Pieces>) -> u32 {
        let count = pieces.as_ref().map_or(0, Pieces::count);
        self.done = vec![Vec::new(); count];
        self.pieces = pieces;
        count as u32
    }
}

/// Take place `k` apart, where it is a film or a photograph by itself.
/// Returns its pieces; 0 where it is one job.
#[no_mangle]
pub extern "C" fn spot_pieces(k: u32) -> u32 {
    with(|d| {
        let search = d.search.as_ref();
        let spot = search.and_then(|s| s.spots.get(k as usize));
        let held = spot.and_then(|s| Some((s, s.held(&d.buffers[CONTENT])?)));
        let pieces = held.and_then(|(s, held)| s.pieces(held));
        d.cut(pieces)
    })
}

/// The job of piece `j` of place `k`, into JOB.
#[no_mangle]
pub extern "C" fn spot_piece(k: u32, j: u32) {
    with(|d| {
        let spot = d.search.as_ref().and_then(|s| s.spots.get(k as usize));
        let held = spot.and_then(|s| s.held(&d.buffers[CONTENT]));
        if let (Some(p), Some(held)) = (&d.pieces, held) {
            d.buffers[JOB] = job::to_piece(p, held, j as usize);
        }
    });
}

/// Take piece `j` from ANSWER.
#[no_mangle]
pub extern "C" fn piece_done(j: u32) {
    with(|d| d.done[j as usize] = std::mem::take(&mut d.buffers[ANSWER]));
}

/// Put the written pieces of place `k` together.
#[no_mangle]
pub extern "C" fn spot_whole(k: u32) {
    with(|d| {
        let (pieces, done) = (d.pieces.take(), std::mem::take(&mut d.done));
        let spot = d.search.as_ref().and_then(|s| s.spots.get(k as usize));
        let held = spot.and_then(|s| s.held(&d.buffers[CONTENT]));
        let shown = pieces.zip(held).and_then(|(p, held)| p.shown(held, &done));
        if let Some(s) = d.shown.get_mut(k as usize) {
            *s = shown;
        }
    });
}

/// Lay the content out in lanes. Returns how many.
#[no_mangle]
pub extern "C" fn plan() -> i32 {
    with(|d| {
        let Some(search) = d.search.take() else {
            return say(d, "nothing to lay out");
        };
        let shown = std::mem::take(&mut d.shown);
        d.video =
            unpack::assemble(&d.buffers[CONTENT], &search.spots, shown.clone()).map(|o| o.video);
        let near = beside(&d.archive, &d.near);
        let made = search.plan(&d.buffers[CONTENT], &near, shown).map(|plan| {
            let count = plan.lanes.len();
            d.written = vec![Written::default(); count];
            d.wrong = vec![Vec::new(); count];
            d.plan = Some(plan);
            count
        });
        answer(d, made)
    })
}

/// The job of writing lane `k`, into JOB; the scenes it reads, into PICTURE
/// as 32 bit numbers.
#[no_mangle]
pub extern "C" fn lane(k: u32) {
    with(|d| {
        if let Some(p) = &d.plan {
            d.buffers[JOB] = job::to_write(p, k as usize);
            let scenes = p.scenes(k as usize);
            d.buffers[PICTURE] = scenes
                .iter()
                .flat_map(|s| (*s as u32).to_le_bytes())
                .collect();
        }
    });
}

/// Take the answer in ANSWER, with MISSED, for lane `k`.
#[no_mangle]
pub extern "C" fn lane_done(k: u32) -> i32 {
    with(|d| {
        let read = job::answer(&d.buffers[ANSWER]).map(|w| {
            d.written[k as usize] = w;
            d.wrong[k as usize] = std::mem::take(&mut d.buffers[MISSED]);
            1
        });
        answer(d, read)
    })
}

/// Put the lanes together. Returns the object's bytes, 0 when opening the
/// content did not pay and it is to be laid out closed.
#[no_mangle]
pub extern "C" fn finish() -> i32 {
    with(|d| {
        let Some(plan) = d.plan.take() else {
            return say(d, "nothing to put together");
        };
        let scenes: Vec<Vec<usize>> = (0..plan.lanes.len()).map(|k| plan.scenes(k)).collect();
        let written = std::mem::take(&mut d.written);
        let object = plan.finish(&written);
        if !object.pays() {
            return 0;
        }
        if !object.opened {
            d.video = None;
        }
        let wrong = std::mem::take(&mut d.wrong);
        d.missed = spread(&object, &scenes, &wrong);
        d.hold(object);
        d.buffers[OBJECT].len() as i32
    })
}

/// The missed bits of every byte of the stream; none when it all went
/// straight.
fn spread(object: &Object, scenes: &[Vec<usize>], wrong: &[Vec<u8>]) -> Vec<u8> {
    if object.writing == Writing::Straight {
        return Vec::new();
    }
    let mut out = vec![255u8; object.fresh() as usize];
    for (scenes, wrong) in scenes.iter().zip(wrong) {
        for (s, w) in scenes.iter().zip(wrong.chunks(SCENE_BYTES)) {
            let from = s * SCENE_BYTES;
            if let Some(place) = out.get_mut(from..from + w.len()) {
                place.copy_from_slice(w);
            }
        }
    }
    out
}

// --- QR video to content ------------------------------------------------

/// Forget everything but the difference video's symbols and the archive.
#[no_mangle]
pub extern "C" fn forget() {
    with(|d| {
        d.film = (0..d.cuts.len()).filter_map(|i| d.payload(i)).collect();
        for b in &mut d.buffers {
            *b = Vec::new();
        }
        d.cuts = Vec::new();
        d.object = None;
        d.video = None;
        d.missed = Vec::new();
    });
}

/// Read every symbol in hand and put the object together from what was read.
/// Returns its lanes.
#[no_mangle]
pub extern "C" fn open() -> i32 {
    with(|d| {
        let film = std::mem::take(&mut d.film);
        let read = (|| {
            let mut seen = Vec::with_capacity(film.len());
            for f in film {
                let symbol = d.layouts.draw(&f)?;
                seen.push(d.layouts.read(&symbol)?.0);
            }
            Object::from_frames(seen.iter().map(Vec::as_slice))
        })();
        let lanes = read.and_then(|o| begin(d, o));
        answer(d, lanes)
    })
}

/// Draw the scene of `line` symbols that begins at symbol `first` of the
/// difference video, into PICTURE: four bytes a cell. Returns its side.
#[no_mangle]
pub extern "C" fn coloured(line: u32, first: u32) -> i32 {
    with(|d| {
        let Some(line) = Line::new(line as usize) else {
            return say(d, "there is no such line");
        };
        let first = first as usize;
        let last = (first + line.count()).min(d.cuts.len());
        let payloads: Vec<Vec<u8>> = (first..last).filter_map(|i| d.payload(i)).collect();
        let payloads: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        match line.draw(&payloads, &mut d.layouts) {
            Ok((side, cells)) => {
                d.buffers[PICTURE] = cells;
                side as i32
            }
            Err(e) => say(d, &e.to_string()),
        }
    })
}

/// Forget the object and every symbol: a coloured film is about to be read.
#[no_mangle]
pub extern "C" fn unread() {
    with(|d| d.film = Vec::new());
}

/// Read the scene of `line` symbols and `side` cells in FILM, four bytes a
/// cell, and keep what its symbols say. Returns how many there were.
#[no_mangle]
pub extern "C" fn uncolour(line: u32, side: u32) -> i32 {
    with(|d| {
        let Some(line) = Line::new(line as usize) else {
            return say(d, "there is no such line");
        };
        match line.read(side as usize, &d.buffers[FILM], &mut d.layouts) {
            Ok((payloads, _)) => {
                let count = payloads.len();
                d.film.extend(payloads);
                count as i32
            }
            Err(e) => say(d, &e.to_string()),
        }
    })
}

/// Put the object together from the symbols read so far. Returns its lanes.
#[no_mangle]
pub extern "C" fn gathered() -> i32 {
    with(|d| {
        let film = std::mem::take(&mut d.film);
        let object = Object::from_frames(film.iter().map(Vec::as_slice));
        let lanes = object.and_then(|o| begin(d, o));
        answer(d, lanes)
    })
}

/// Hold the stored form in OBJECT to be drawn: [`coloured`] and
/// [`difference`] show its symbols. Returns how many there are.
#[no_mangle]
pub extern "C" fn hold_film() -> i32 {
    with(|d| {
        d.film = Vec::new();
        let bytes = std::mem::take(&mut d.buffers[OBJECT]);
        let held = Object::from_bytes(&bytes).map(|o| {
            d.hold(o);
            d.cuts.len()
        });
        answer(d, held)
    })
}

/// Read the stored form in OBJECT. Returns its lanes.
#[no_mangle]
pub extern "C" fn load() -> i32 {
    with(|d| {
        d.buffers[CONTENT] = Vec::new();
        let bytes = std::mem::take(&mut d.buffers[OBJECT]);
        let lanes = Object::from_bytes(&bytes).and_then(|o| begin(d, o));
        answer(d, lanes)
    })
}

fn begin(d: &mut Desk, object: Object) -> Result<usize, VideoError> {
    let named = |k: &usize| object.references.contains(&name(&d.archive[*k].root));
    let named: Vec<usize> = (0..d.archive.len()).filter(named).collect();
    let play = Play::new(&object, &beside(&d.archive, &named))?;
    let count = play.lanes.len();
    d.read = vec![Read::default(); count];
    d.wrong = vec![Vec::new(); count];
    d.object = Some(object);
    d.play = Some(play);
    Ok(count)
}

/// The job of reading lane `k`, into JOB; the scenes it reads, into PICTURE.
#[no_mangle]
pub extern "C" fn read_lane(k: u32) {
    with(|d| {
        if let Some(p) = &d.play {
            d.buffers[JOB] = job::to_read(p, k as usize);
            let scenes = &p.lanes[k as usize].scenes;
            d.buffers[PICTURE] = scenes
                .iter()
                .flat_map(|s| (*s as u32).to_le_bytes())
                .collect();
        }
    });
}

/// Take the answer in ANSWER, with MISSED, for lane `k`.
#[no_mangle]
pub extern "C" fn read_done(k: u32) -> i32 {
    with(|d| {
        let read = job::answer(&d.buffers[ANSWER]).map(|w| {
            d.read[k as usize] = (w.bytes, w.ends);
            d.wrong[k as usize] = std::mem::take(&mut d.buffers[MISSED]);
            1
        });
        answer(d, read)
    })
}

/// Put the lanes together to the content video. Returns the stacks of
/// symbols to draw and read.
#[no_mangle]
pub extern "C" fn join() -> i32 {
    with(|d| {
        let (Some(mut play), Some(mut object)) = (d.play.take(), d.object.take()) else {
            return say(d, "nothing to put together");
        };
        d.originals = std::mem::take(&mut play.originals);
        let scenes: Vec<Vec<usize>> = play.lanes.iter().map(|l| l.scenes.clone()).collect();
        let read = std::mem::take(&mut d.read);
        let video = play.join(&mut object, read).map(|video| {
            let wrong = std::mem::take(&mut d.wrong);
            d.missed = spread(&object, &scenes, &wrong);
            let count = video::stacks(video.len());
            d.seen = vec![Vec::new(); count];
            d.video = Some(video);
            d.hold(object);
            count
        });
        answer(d, video)
    })
}

/// The job of drawing and reading stack `k`, into JOB.
#[no_mangle]
pub extern "C" fn stack(k: u32) {
    with(|d| d.buffers[JOB] = job::to_draw(d.shows(), k as usize));
}

/// Take what the symbols of stack `k` said from ANSWER.
#[no_mangle]
pub extern "C" fn stack_done(k: u32) {
    with(|d| d.seen[k as usize] = std::mem::take(&mut d.buffers[ANSWER]));
}

/// The content video is read from its symbols. Returns the places to pack
/// again.
#[no_mangle]
pub extern "C" fn close() -> i32 {
    with(|d| {
        let seen = std::mem::take(&mut d.seen).concat();
        if seen != d.shows() {
            return say(d, "a symbol did not read");
        }
        if !d.object.as_ref().is_some_and(|o| o.opened) {
            d.packed = Vec::new();
            return 0;
        }
        let Some(count) = Closing::new(d.shows(), &d.originals()).map(|c| c.count()) else {
            return say(d, &VideoError::Mismatch.to_string());
        };
        d.packed = vec![None; count];
        count as i32
    })
}

/// The job of packing place `k` again, into JOB.
#[no_mangle]
pub extern "C" fn pack(k: u32) {
    with(|d| {
        let job = Closing::new(d.shows(), &d.originals())
            .and_then(|c| Some(job::to_close(&c.place(k as usize)?)));
        d.buffers[JOB] = job.unwrap_or_default();
    });
}

/// Take packed place `k` apart, where it is a film or a photograph by itself.
/// Returns its pieces; 0 where it is one job.
#[no_mangle]
pub extern "C" fn pack_pieces(k: u32) -> u32 {
    with(|d| {
        let pieces =
            Closing::new(d.shows(), &d.originals()).and_then(|c| c.place(k as usize)?.pieces());
        d.cut(pieces)
    })
}

/// The job of piece `j` of packed place `k`, into JOB.
#[no_mangle]
pub extern "C" fn pack_piece(k: u32, j: u32) {
    with(|d| {
        let job = Closing::new(d.shows(), &d.originals()).and_then(|c| {
            let place = c.place(k as usize)?;
            Some(job::to_piece(d.pieces.as_ref()?, place.shown, j as usize))
        });
        d.buffers[JOB] = job.unwrap_or_default();
    });
}

/// Put the read pieces of packed place `k` together.
#[no_mangle]
pub extern "C" fn pack_whole(k: u32) {
    with(|d| {
        let (pieces, done) = (d.pieces.take(), std::mem::take(&mut d.done));
        let held = Closing::new(d.shows(), &d.originals())
            .and_then(|c| pieces?.held(c.place(k as usize)?.shown, &done));
        d.packed[k as usize] = held;
    });
}

/// Take packed place `k` from ANSWER.
#[no_mangle]
pub extern "C" fn pack_done(k: u32) {
    with(|d| d.packed[k as usize] = Some(std::mem::take(&mut d.buffers[ANSWER])));
}

/// The content, held to the root in the cover, into CONTENT.
#[no_mangle]
pub extern "C" fn whole_content() -> i32 {
    with(|d| {
        let Some(object) = d.object.take() else {
            return say(d, "nothing is open");
        };
        let content = if object.opened {
            Closing::new(d.shows(), &d.originals()).and_then(|c| c.finish(&d.packed))
        } else {
            d.video.take()
        };
        d.packed = Vec::new();
        let content = content.filter(|c| object.is(c));
        d.object = Some(object);
        match content {
            Some(c) => {
                d.buffers[CONTENT] = c;
                d.buffers[CONTENT].len() as i32
            }
            None => say(d, &VideoError::Mismatch.to_string()),
        }
    })
}

// --- what the page tells of it ------------------------------------------

/// Numbers of the object in hand: 0 shown bytes, 1 bytes that stand in the
/// archive, 2 bytes that stand in the content itself, 3 lanes, 4 bytes that
/// went straight, 5 references, 6 whether the content was opened, 7
/// photographs written from their originals.
#[no_mangle]
pub extern "C" fn fact(which: u32) -> f64 {
    with(|d| {
        let Some(o) = &d.object else { return 0.0 };
        let copied = |own: bool| -> u64 {
            let copies = o.map.copies.iter().filter(|c| (c.source == 0) == own);
            copies.map(|c| c.len).sum()
        };
        (match which {
            0 => o.shown,
            1 => copied(false),
            2 => copied(true),
            3 => match &o.writing {
                Writing::Straight => 0,
                Writing::Difference { lanes, .. } => lanes.len() as u64,
            },
            4 => match &o.writing {
                Writing::Straight => o.fresh(),
                Writing::Difference { parts, .. } => {
                    let straight = parts.iter().filter(|p| p.lane.is_none());
                    straight.map(|p| p.len as u64).sum()
                }
            },
            5 => o.references.len() as u64,
            6 => u64::from(o.opened),
            _ if o.opened && !o.references.is_empty() => d.copies() as u64,
            _ => 0,
        }) as f64
    })
}

/// Symbols of the difference video.
#[no_mangle]
pub extern "C" fn frames() -> u32 {
    with(|d| d.cuts.len() as u32)
}

/// Scenes of the content video.
#[no_mangle]
pub extern "C" fn scenes() -> u32 {
    with(|d| d.shows().len().div_ceil(SCENE_BYTES) as u32)
}

/// Of every scene of the content video: the bytes stored of it, the bits the
/// machine missed, and the symbol that carries it (the first one when all of
/// it stands somewhere already), as 32 bit numbers into PICTURE.
#[no_mangle]
pub extern "C" fn weights() {
    with(|d| {
        let Some(o) = &d.object else { return };
        let count = d.shows().len().div_ceil(SCENE_BYTES);
        let mut out = vec![[0u32; 3]; count];
        let cover = d.buffers[OBJECT].len() - o.ends.last().copied().unwrap_or(0);
        for (fresh, place, len) in o.map.places(o.shown) {
            let (mut f, mut p, mut left) = (fresh as usize, place as usize, len as usize);
            while left > 0 {
                let (scene, of) = (f / SCENE_BYTES, p / SCENE_BYTES);
                let n = left
                    .min(SCENE_BYTES - f % SCENE_BYTES)
                    .min(SCENE_BYTES - p % SCENE_BYTES);
                let end = o.ends.get(scene).copied().unwrap_or(0);
                let from = scene
                    .checked_sub(1)
                    .and_then(|s| o.ends.get(s))
                    .copied()
                    .unwrap_or(0);
                let size = SCENE_BYTES.min(o.fresh() as usize - scene * SCENE_BYTES);
                let slot = &mut out[of];
                if slot[0] == 0 {
                    slot[2] = d.cuts.partition_point(|s| s.1 <= cover + from) as u32;
                }
                slot[0] += ((end - from) * n).div_ceil(size) as u32;
                slot[1] += match d.missed.get(f..f + n) {
                    Some(m) => m.iter().map(|m| m.count_ones()).sum(),
                    None => 8 * n as u32,
                };
                (f, p, left) = (f + n, p + n, left - n);
            }
        }
        d.buffers[PICTURE] = out.iter().flatten().flat_map(|v| v.to_le_bytes()).collect();
    });
}

fn show_symbol(d: &mut Desk, payload: &[u8]) -> i32 {
    match d.layouts.draw(payload) {
        Ok(s) => {
            d.buffers[PICTURE] = s.modules;
            s.side as i32
        }
        Err(e) => say(d, &e.to_string()),
    }
}

/// Draw symbol `i` of the difference video into PICTURE. Returns its side.
#[no_mangle]
pub extern "C" fn difference(i: u32) -> i32 {
    with(|d| match d.payload(i as usize) {
        Some(p) => show_symbol(d, &p),
        None => say(d, "no such symbol"),
    })
}

fn piece(b: &[u8], i: u32) -> &[u8] {
    b.chunks(SCENE_BYTES).nth(i as usize).unwrap_or_default()
}

/// Draw scene `i` of the content video into PICTURE. Returns its side.
#[no_mangle]
pub extern "C" fn whole(i: u32) -> i32 {
    with(|d| {
        let count = d.shows().len().div_ceil(SCENE_BYTES) as u64;
        let p = scene_frame(piece(d.shows(), i), u64::from(i), count);
        show_symbol(d, &p)
    })
}

/// Draw what the machine missed in scene `i` into PICTURE: a dark module
/// where the expected symbol and the real one differ. What stands somewhere
/// already is expected, what goes straight is not.
#[no_mangle]
pub extern "C" fn missed(i: u32) -> i32 {
    with(|d| {
        let count = d.shows().len().div_ceil(SCENE_BYTES) as u64;
        let mut m = vec![0u8; piece(d.shows(), i).len()];
        let from = i as usize * SCENE_BYTES;
        if let Some(o) = &d.object {
            for (fresh, place, len) in o.map.places(o.shown) {
                let (a, b) = (place as usize, (place + len) as usize);
                for at in a.max(from)..b.min(from + m.len()) {
                    // Where no machine read, none was wrong.
                    let f = fresh as usize + at - a;
                    if d.straight.get(f / SCENE_BYTES) == Some(&false) {
                        m[at - from] = d.missed.get(f).copied().unwrap_or(0);
                    }
                }
            }
        }
        let zero = scene_frame(&vec![0; m.len()], u64::from(i), count);
        let p = scene_frame(&m, u64::from(i), count);
        let side = show_symbol(d, &zero);
        let base = std::mem::take(&mut d.buffers[PICTURE]);
        show_symbol(d, &p);
        for (a, b) in d.buffers[PICTURE].iter_mut().zip(&base) {
            *a ^= b;
        }
        side
    })
}

/// About how many bytes the content video would take as a GIF of three
/// pixels a module: a few of its scenes are drawn and the rest reckoned.
#[no_mangle]
pub extern "C" fn whole_film() -> f64 {
    with(|d| {
        let shown = d.shows();
        let frames = shown.len().div_ceil(SCENE_BYTES);
        let some = content_frames(&shown[..shown.len().min(12 * SCENE_BYTES)]);
        match draw_all(&some, &mut d.layouts) {
            Ok(s) if !s.is_empty() => {
                gif::write(&s, 3, 12).len() as f64 / s.len() as f64 * frames as f64
            }
            _ => 0.0,
        }
    })
}

/// Write the difference video as a GIF of `scale` pixels a module.
#[no_mangle]
pub extern "C" fn film(scale: u32, time: u32) -> i32 {
    let payloads: Vec<Vec<u8>> = with(|d| (0..d.cuts.len()).filter_map(|i| d.payload(i)).collect());
    with(|d| match draw_all(&payloads, &mut d.layouts) {
        Ok(s) => {
            d.buffers[FILM] = gif::write(&s, scale as usize, time as u16);
            d.buffers[FILM].len() as i32
        }
        Err(e) => say(d, &e.to_string()),
    })
}

/// Take the symbols from the GIF in FILM. Returns how many.
#[no_mangle]
pub extern "C" fn unfilm() -> i32 {
    with(|d| {
        let film = std::mem::take(&mut d.buffers[FILM]);
        let Some(pictures) = gif::read(&film) else {
            return say(d, "not a GIF this page can read");
        };
        d.film.clear();
        for p in &pictures {
            let read = gif::sample(p).and_then(|s| d.layouts.read(&s).ok());
            match read {
                Some((payload, _)) => d.film.push(payload),
                None => return say(d, "a picture shows no symbol"),
            }
        }
        d.film.len() as i32
    })
}

/// The place a frame names for itself and how many there are.
fn place(payload: &[u8]) -> Option<(u32, u32)> {
    let mut rest = payload.strip_prefix(&[0xBD])?.get(1..)?.iter();
    let mut number = || {
        let mut n = 0u32;
        for shift in (0..32).step_by(7) {
            let b = u32::from(*rest.next()?);
            n |= (b & 127) << shift;
            if b < 128 {
                return Some(n);
            }
        }
        None
    };
    Some((number()?, number()?))
}

/// Look at one picture of a film: grey pixels in FILM, `width` to a row.
/// Returns the place its symbol names, or -1 when nothing reads. `first`
/// starts a new film.
#[no_mangle]
pub extern "C" fn see(width: u32, first: u32) -> i32 {
    with(|d| {
        if first == 1 {
            d.film.clear();
            d.expected = 0;
        }
        let grey = std::mem::take(&mut d.buffers[FILM]);
        let width = (width as usize).max(1);
        let picture = gif::Picture {
            width,
            height: grey.len() / width,
            grey,
        };
        let Some((payload, _)) = gif::sample(&picture).and_then(|s| d.layouts.read(&s).ok()) else {
            return -1;
        };
        let Some((index, count)) = place(&payload) else {
            return -1;
        };
        if first == 2 {
            return index as i32;
        }
        d.expected = count;
        if !d.film.contains(&payload) {
            d.film.push(payload);
        }
        index as i32
    })
}

/// How many symbols the film seen last has.
#[no_mangle]
pub extern "C" fn expected() -> u32 {
    with(|d| d.expected)
}

/// The object in OBJECT as text, into TEXT.
#[no_mangle]
pub extern "C" fn write_text() -> u32 {
    with(|d| {
        d.buffers[TEXT] = text::write(&d.buffers[OBJECT]).into_bytes();
        d.buffers[TEXT].len() as u32
    })
}

/// The first symbols of the object as text, into TEXT: what a page shows of
/// a long one. Returns how many characters the whole text has.
#[no_mangle]
pub extern "C" fn text_head() -> f64 {
    with(|d| {
        let object = &d.buffers[OBJECT];
        let head = &object[..object.len().min(2 * SCENE_BYTES)];
        let some = if head.len() < object.len() {
            let mut some = text::write_long(head);
            some.truncate(some.trim_end().rfind('\n').map_or(some.len(), |at| at + 1));
            some
        } else {
            text::write(object)
        };
        let all = text::length(object.len());
        d.buffers[TEXT] = some.into_bytes();
        all as f64
    })
}

/// The object a text in TEXT carries, into OBJECT.
#[no_mangle]
pub extern "C" fn read_text() -> i32 {
    with(|d| {
        let t = std::mem::take(&mut d.buffers[TEXT]);
        let read = std::str::from_utf8(&t)
            .map_err(|_| text::TextError::Frame)
            .and_then(text::read);
        match read {
            Ok(o) => {
                d.buffers[OBJECT] = o;
                d.buffers[OBJECT].len() as i32
            }
            Err(e) => say(d, &e.to_string()),
        }
    })
}
