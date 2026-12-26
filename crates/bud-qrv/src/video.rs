//! The QR video of a content, and the video of its differences.
//!
//! ```text
//! content            the person's bytes
//!   | a packed format is opened first, so the video shows what is inside
//!   | cut into scenes of 2 911 bytes, each drawn as one QR symbol
//! content video      N symbols, version 40-L
//!   | every scene is laid beside the ones both sides already hold: what
//!   | stands there is an address and nothing else ([`map`](crate::map))
//!   | the machine says which byte comes next; what it did not expect is
//!   | written ([`machine`](crate::machine))
//!   | where that gains nothing notable, the scenes go straight
//! difference video   the reference scene, then what the next scenes add,
//!   |                as many scenes to a symbol as fit
//! object             the same bytes without the symbols' patterns: what the
//!                    network stores
//! ```
//!
//! Every arrow turns back exactly. [`Object::open`] plays the differences,
//! draws every scene of the content video and takes the content from the
//! symbols it reads: there is no way to the content that is not the video.

use crate::machine::{
    self, Blind, Geometry, Haste, MachineError, Number, Scene, Setup, Turn, Watch, Written,
    SCENE_BYTES,
};
use crate::map::{Map, Shelves};
use crate::plane::{self, Plane, NOTABLE};
use crate::qr::{Layouts, QrError, Symbol};
use crate::straight;
use crate::unpack::{self, Original, Place, Section, Shown, Spot, Stands, Wish};
use bud_codec::jpeg::copy::Look;
use sha2::{Digest, Sha256};
use std::borrow::Cow;

/// The first byte of every frame.
const FRAME: u8 = 0xBD;
/// A scene of the content video.
const WHOLE: u8 = b'V';
/// The reference scene of a difference video: the cover and the first scenes.
const REFERENCE: u8 = b'R';
/// Later scenes of a difference video.
const DIFFERENCE: u8 = b'F';
/// The first bytes of an object.
pub(crate) const MAGIC: [u8; 4] = *b"BQV3";
/// A content of up to so many bytes is held to four bytes of its root, a
/// longer one to eight: under a short one every byte counts.
const SMALL: u64 = 64 << 10;
/// What an object of the first machine began with.
const FIRST: [u8; 4] = *b"BQV1";
/// Most bytes of differences in one frame.
const MOST: usize = 2_940;
/// The longest content one object carries.
const MAX_CONTENT: u64 = 1 << 30;
/// The most references one object names.
pub const MOST_REFERENCES: usize = 16;

/// Why a video or an object was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VideoError {
    /// Not a frame of a B.U.D. video.
    NotAFrame,
    /// Frame `0` of the pair is missing; the other is the count.
    Missing(u64, u64),
    /// Two frames of one place disagree.
    Conflict(u64),
    /// The object ends early or its cover does not read.
    Cover,
    /// The object was written by the first machine.
    First,
    /// The content is longer than a gibibyte.
    TooLong(u64),
    /// A reference named by the cover was not given.
    Reference(Name),
    /// What was read is not what was written.
    Mismatch,
    /// A symbol did not read.
    Qr(QrError),
    /// The machine refused the stream.
    Machine(MachineError),
}

impl std::fmt::Display for VideoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAFrame => write!(f, "not a frame of a B.U.D. video"),
            Self::Missing(i, n) => write!(f, "frame {i} of {n} is missing"),
            Self::Conflict(i) => write!(f, "two frames claim place {i}"),
            Self::Cover => write!(f, "the cover does not read"),
            Self::First => write!(f, "the first machine wrote this video"),
            Self::TooLong(n) => write!(f, "{n} bytes are more than one object carries"),
            Self::Reference(id) => write!(f, "a nearest content is not here: {:02x?}", &id[..4]),
            Self::Mismatch => write!(f, "the video read back is not the one written"),
            Self::Qr(e) => write!(f, "{e}"),
            Self::Machine(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for VideoError {}

impl From<QrError> for VideoError {
    fn from(e: QrError) -> Self {
        Self::Qr(e)
    }
}

impl From<MachineError> for VideoError {
    fn from(e: MachineError) -> Self {
        Self::Machine(e)
    }
}

pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 128 {
        out.push((v & 127) as u8 | 128);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn take_varint(bytes: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let (&b, rest) = bytes.split_first()?;
        *bytes = rest;
        if i == 9 && b > 1 {
            return None;
        }
        v |= u64::from(b & 127) << (7 * i);
        if b < 128 {
            return if b == 0 && i > 0 { None } else { Some(v) };
        }
    }
    None
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = bytes.split_at_checked(n)?;
    *bytes = rest;
    Some(head)
}

/// The payload of one symbol.
fn frame(kind: u8, index: u64, count: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 12);
    out.extend([FRAME, kind]);
    put_varint(&mut out, index);
    put_varint(&mut out, count);
    out.extend_from_slice(body);
    out
}

struct Frame<'a> {
    kind: u8,
    index: u64,
    count: u64,
    body: &'a [u8],
}

fn parse_frame(payload: &[u8]) -> Result<Frame<'_>, VideoError> {
    let mut rest = payload;
    let parsed = (|| {
        let head = take(&mut rest, 2)?;
        if head[0] != FRAME || !matches!(head[1], WHOLE | REFERENCE | DIFFERENCE) {
            return None;
        }
        let index = take_varint(&mut rest)?;
        let count = take_varint(&mut rest)?;
        (index < count).then_some((head[1], index, count))
    })();
    let (kind, index, count) = parsed.ok_or(VideoError::NotAFrame)?;
    Ok(Frame {
        kind,
        index,
        count,
        body: rest,
    })
}

/// The payload of one symbol of the content video.
///
/// WIRING: a page that plays a video draws single scenes with it.
#[must_use]
pub fn scene_frame(scene: &[u8], index: u64, count: u64) -> Vec<u8> {
    frame(WHOLE, index, count, scene)
}

/// The payload of symbol `index` of a difference video of `count`.
#[must_use]
pub fn difference_frame(body: &[u8], index: u64, count: u64) -> Vec<u8> {
    let kind = if index == 0 { REFERENCE } else { DIFFERENCE };
    frame(kind, index, count, body)
}

/// The scenes of a content.
pub fn scenes(content: &[u8]) -> impl Iterator<Item = &[u8]> {
    content.chunks(SCENE_BYTES)
}

/// The symbols' payloads of the content video.
#[must_use]
pub fn content_frames(content: &[u8]) -> Vec<Vec<u8>> {
    let count = content.len().div_ceil(SCENE_BYTES) as u64;
    scenes(content)
        .enumerate()
        .map(|(i, s)| scene_frame(s, i as u64, count))
        .collect()
}

/// The root of a content's QR video: a Merkle root over its scenes. A path
/// from one scene to it proves that the symbol in hand belongs to that video.
///
/// WIRING: the storage path keeps it beside the content id, which it does not
/// replace.
#[must_use]
pub fn video_root(content: &[u8]) -> [u8; 32] {
    let mut row: Vec<[u8; 32]> = scenes(content)
        .enumerate()
        .map(|(i, s)| {
            let mut h = Sha256::new();
            h.update(b"BDLM_QR_SCENE_V1");
            h.update((i as u64).to_le_bytes());
            h.update(s);
            h.finalize().into()
        })
        .collect();
    while row.len() > 1 {
        row = row
            .chunks(2)
            .map(|pair| match pair {
                [a, b] => {
                    let mut h = Sha256::new();
                    h.update(b"BDLM_QR_NODE_V1");
                    h.update(a);
                    h.update(b);
                    h.finalize().into()
                }
                other => other.first().copied().unwrap_or([0; 32]),
            })
            .collect();
    }
    let mut h = Sha256::new();
    h.update(b"BDLM_QR_VIDEO_V1");
    h.update((content.len() as u64).to_le_bytes());
    h.update(row.first().copied().unwrap_or([0; 32]));
    h.finalize().into()
}

/// One machine of an object: the plane it reads and how readily it asks for
/// whole bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lane {
    /// The plane of its bytes.
    pub geometry: Geometry,
    /// Its haste.
    pub haste: Haste,
}

/// Scenes of an object that stand together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// Their bytes.
    pub len: usize,
    /// The lane that reads them; none when they go straight.
    pub lane: Option<u32>,
    /// Bytes they take in the object.
    pub stored: usize,
}

/// How the bytes no address covers are written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Writing {
    /// As they are: no machine shortens them notably.
    Straight,
    /// As differences.
    Difference {
        /// The machines.
        lanes: Vec<Lane>,
        /// The scenes, in order.
        parts: Vec<Part>,
    },
}

/// A content's QR video, stored as its differences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The content's length.
    pub len: u64,
    /// The video shows what is inside the content.
    pub opened: bool,
    /// The bytes the video shows: `len`, unless it was opened.
    pub shown: u64,
    /// The first eight bytes of the content's [`video_root`].
    pub check: [u8; 8],
    /// The roots of the contents that stand in B.U.D. already and that this
    /// one leans on.
    pub references: Vec<Name>,
    /// It leans on what is inside the references.
    pub inside: bool,
    /// Where the scenes already stand.
    pub map: Map,
    /// How the rest is written.
    pub writing: Writing,
    /// The differences, one scene after another.
    pub bytes: Vec<u8>,
    /// Where each scene's difference ends. Known to the writer; a reader
    /// finds it by opening the object.
    pub ends: Vec<usize>,
}

/// How far a writer goes for one content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Care {
    /// Photographs are opened up to so many bytes together.
    pub photos: usize,
    /// The content stays packed.
    pub closed: bool,
    /// Every opened place is packed again at once, and stays closed when it
    /// does not come back. A writer that opens the whole object before it
    /// lets go of the content needs that only after the whole failed.
    pub checked: bool,
    /// Processors to use.
    pub threads: usize,
}

impl Default for Care {
    fn default() -> Self {
        Self {
            photos: 256 << 20,
            closed: false,
            checked: true,
            threads: 1,
        }
    }
}

/// Bytes one machine reads of a long lane.
const PIECE: usize = 2 << 20;
/// Longer than this, a lane is written in pieces.
const ONE_PIECE: usize = 4 << 20;
/// The most near bytes a machine reads first for a long content.
const NEAR: usize = 1 << 20;
/// So few new bytes are not worth opening a content for, when they are not
/// one of 256 in it either.
const LITTLE: u64 = 4_096;
/// The fewest even scenes together that go straight.
const TOGETHER: usize = 2;
/// The most lanes of one object.
const MOST_LANES: usize = 4_096;

/// So many bytes of one object the deep reader reads at most, in pieces of
/// [`PIECE`]: nobody waits long for them.
pub(crate) const DEEP: usize = 8 << 20;
/// The most lanes of one object it reads: every one of them takes a copy of
/// all it has read.
const MOST_DEEP: usize = 64;
/// The lane of most short contents.
const USUAL: Lane = Lane {
    geometry: Geometry::Text,
    haste: Haste::Deep,
};

/// What a content is held to when it comes back: the first bytes of its
/// root, the last four of them nought for a small one.
fn check_of(content: &[u8]) -> [u8; 8] {
    let mut check = [0u8; 8];
    let held = held_by(content.len() as u64);
    check[..held].copy_from_slice(&video_root(content)[..held]);
    check
}

/// How many bytes of its root hold a content of `len` bytes.
const fn held_by(len: u64) -> usize {
    if len <= SMALL {
        4
    } else {
        8
    }
}

/// The haste for so many bytes the deep reader does not read.
const fn haste_for(read: usize) -> Haste {
    match read {
        0..=262_144 => Haste::None,
        262_145..=ONE_PIECE => Haste::Some,
        _ => Haste::More,
    }
}

/// A content whose packed places are found and not opened yet: every one is
/// work of its own.
#[derive(Debug)]
pub struct Search {
    even: Vec<bool>,
    care: Care,
    /// The content laid over the references as they are, and its new bytes.
    plain: Option<(u64, Map)>,
    /// The references, opened; none when the places lean on whole ones.
    inside: Vec<Vec<u8>>,
    /// The packed places worth opening.
    pub spots: Vec<Spot>,
    /// The originals of its photographs: their names, and their places among
    /// the references.
    originals: Vec<(u32, usize)>,
}

/// What an object calls a content it leans on: the first bytes of its video
/// root. They tell it from every other content there is; and should two ever
/// share them, what comes back is still held to its check.
pub type Name = [u8; 8];

/// The name of the content with this video root.
#[must_use]
pub const fn name(root: &[u8; 32]) -> Name {
    let [a, b, c, d, e, f, g, h, ..] = *root;
    [a, b, c, d, e, f, g, h]
}

/// How an object calls a photograph's original.
const fn short(name: Name) -> u32 {
    let [a, b, c, d, ..] = name;
    u32::from_le_bytes([a, b, c, d])
}

impl Search {
    /// Look at `content` beside `references`.
    #[must_use]
    pub fn new(content: &[u8], references: &[&[u8]], care: Care) -> Self {
        Self::beside(content, references, None, care)
    }

    /// [`Self::new`] where it is known what the references that are pictures
    /// look like ([`unpack::look`]).
    #[must_use]
    pub fn beside(
        content: &[u8],
        references: &[&[u8]],
        looks: Option<&[Option<Look>]>,
        care: Care,
    ) -> Self {
        let even = straight::scenes(content);
        let mut found = Self {
            even,
            care,
            plain: None,
            inside: Vec::new(),
            spots: Vec::new(),
            originals: Vec::new(),
        };
        let whole = Shelves::new(references.to_vec());
        if !references.is_empty() {
            let map = whole.cut(content, true, &found.even);
            let new = content.len() as u64 - map.copied();
            found.plain = Some((new, map));
            if new <= LITTLE && new * 256 <= content.len() as u64 {
                found.care.closed = true;
            }
        }
        if found.care.closed {
            return found;
        }
        let mut wish = Wish {
            photos: care.photos,
            stands: None,
            original: None,
        };
        if references.is_empty() {
            // A film that shows the same slices again and again is told by
            // addresses alone; opened, every one of them would be new.
            if unpack::filmed(content) {
                let map = whole.cut(content, true, &found.even);
                let new = content.len() as u64 - map.copied();
                found.care.closed = 2 * new < content.len() as u64;
                found.plain = found.care.closed.then_some((new, map));
            }
            if !found.care.closed {
                found.spots = unpack::spots(content, wish).spots;
            }
            return found;
        }
        let opened: Vec<Vec<u8>> = references.iter().map(|r| unpack::shelf(r)).collect();
        let inside = Shelves::new(opened.iter().map(Vec::as_slice).collect());
        let stands = |b: &[u8]| Stands {
            whole: whole.stands(b),
            inside: inside.stands(b),
        };
        wish.stands = Some(&stands);
        let seen = std::cell::OnceCell::new();
        let whose = |held: &[u8]| {
            let copy = Look::of(held)?;
            let own = || {
                references
                    .iter()
                    .map(|r| unpack::look(r))
                    .collect::<Vec<_>>()
            };
            let looks = looks.unwrap_or_else(|| seen.get_or_init(own));
            let (place, turn) = unpack::nearest_look(&copy, looks)?;
            let name = short(name(&video_root(references.get(place)?)));
            Some(Original { place, name, turn })
        };
        if references.iter().any(|r| unpack::is_picture(r)) {
            wish.original = Some(&whose);
        }
        let places = unpack::spots(content, wish);
        found.spots = places.spots;
        found
            .spots
            .iter()
            .for_each(|s| s.leans(&mut found.originals));
        if places.inside {
            found.inside = opened;
        }
        found
    }

    /// The originals place `k` leans on.
    fn beneath<'a>(&self, references: &[&'a [u8]], k: usize) -> Vec<(u32, &'a [u8])> {
        let mut own = Vec::new();
        self.spots
            .iter()
            .skip(k)
            .take(1)
            .for_each(|s| s.leans(&mut own));
        let one = |o: (u32, usize)| Some((o.0, *references.get(o.1)?));
        own.into_iter().filter_map(one).collect()
    }

    /// Open packed place `k`.
    #[must_use]
    pub fn open(&self, content: &[u8], references: &[&[u8]], k: usize) -> Option<Shown> {
        let s = self.spots.get(k)?;
        let held = s.held(content)?;
        let originals = self.beneath(references, k);
        // One place alone has every processor.
        let threads = if self.spots.len() == 1 {
            self.care.threads
        } else {
            1
        };
        if self.care.checked {
            s.open_wide(held, &originals, threads)
        } else {
            s.show_wide(held, &originals, threads)
        }
    }

    /// Lay the content out, its packed places opened into `shown`.
    ///
    /// # Errors
    ///
    /// [`VideoError::TooLong`].
    pub fn plan(
        self,
        content: &[u8],
        references: &[&[u8]],
        shown: Vec<Option<Shown>>,
    ) -> Result<Plan, VideoError> {
        // Which originals the opened places do need.
        let mut names = Vec::new();
        for (s, o) in self.spots.iter().zip(&shown) {
            if let Some(o) = o.as_ref().filter(|_| !self.originals.is_empty()) {
                let place = Place {
                    packed: s.packed,
                    kind: s.kind,
                    shown: &o.bytes,
                    fix: &o.corrections,
                    held: o.held,
                    originals: &[],
                    deep: 0,
                };
                place.names(&mut names);
            }
        }
        let used = self.originals.iter().filter(|o| names.contains(&o.0));
        let originals: Vec<usize> = used.map(|o| o.1).collect();
        if let Some(o) = unpack::assemble(content, &self.spots, shown) {
            let inside = !self.inside.is_empty();
            let shelves = Shelves::new(if inside {
                self.inside.iter().map(Vec::as_slice).collect()
            } else {
                references.to_vec()
            });
            let mut map = shelves.cut(&o.video, true, &straight::scenes(&o.video));
            for s in &o.sections {
                let (from, to) = (s.from as u64, (s.from + s.len) as u64);
                let rows = s.plane.is_some_and(|p| ROWS(p.geometry));
                if rows && map.leaning(from, to) * 2 < to - from {
                    map.release(from, to);
                }
            }
            // New bytes of an opened content weigh what they weighed packed;
            // where it got shorter, what they weigh.
            let new = o.video.len() as u64 - map.copied();
            let packed = new.min(new * content.len() as u64 / (o.video.len() as u64).max(1));
            if self.plain.as_ref().is_none_or(|p| packed <= p.0) {
                let video = View {
                    bytes: &o.video,
                    sections: &o.sections,
                    opened: true,
                    inside,
                    originals,
                };
                return Plan::lay(content, video, map, references);
            }
        }
        let map = match self.plain {
            Some((_, map)) => map,
            None => Shelves::new(Vec::new()).cut(content, true, &self.even),
        };
        let video = View {
            bytes: content,
            sections: &[],
            opened: false,
            inside: false,
            originals: Vec::new(),
        };
        Plan::lay(content, video, map, references)
    }
}

/// The bytes a QR video shows, before they are laid out.
struct View<'a> {
    bytes: &'a [u8],
    sections: &'a [Section],
    opened: bool,
    inside: bool,
    /// The references its photographs are copies of.
    originals: Vec<usize>,
}

/// What is left to write of a content once everything that stands somewhere
/// is an address: scenes in lanes, each lane for a processor of its own.
#[derive(Debug, Clone)]
pub struct Plan {
    object: Object,
    /// The bytes no address covers.
    stream: Vec<u8>,
    /// What every lane reads and does not write.
    known: Vec<Told>,
    /// The machines; none when the stream goes straight.
    pub lanes: Vec<Lane>,
    parts: Vec<Part>,
    /// The references its photographs are copies of, as a map calls them.
    originals: Vec<u32>,
}

/// Bytes a lane reads without writing them, and where it does.
type Told = (Vec<u8>, Vec<Turn>);

/// What every one of `lanes` reads and does not write: the first plane the
/// near bytes, and every text what stands around its gaps.
fn told(
    map: &Map,
    shelves: &[&[u8]],
    new: u64,
    lanes: &[Lane],
    parts: &[Part],
) -> Option<Vec<Told>> {
    let near = map.prime(shelves, new)?;
    let (bytes, turns) = map.turns(shelves, new)?;
    let first = |k| {
        if Plan::leans(lanes, k) {
            near.clone()
        } else {
            Vec::new()
        }
    };
    let mut out: Vec<Told> = (0..lanes.len()).map(|k| (first(k), Vec::new())).collect();
    // Of every lane the bytes so far; and the bytes of the turns so far.
    let mut read = vec![0; lanes.len()];
    let (mut at, mut from) = (0, 0);
    let mut turns = turns.iter().peekable();
    for p in parts {
        let end = at + p.len;
        while let Some(t) = turns.next_if(|t| t.at < end) {
            let of = &bytes[from..from + t.len];
            from += t.len;
            if let Some(k) = p
                .lane
                .map(|k| k as usize)
                .filter(|k| TEXTS(lanes[*k].geometry))
            {
                out[k].0.extend_from_slice(of);
                let at = read[k] + t.at - at;
                out[k].1.push(Turn { at, len: t.len });
            }
        }
        if let Some(k) = p.lane {
            read[k as usize] += p.len;
        }
        at = end;
    }
    Some(out)
}

/// The scenes of a stream and who reads them.
struct Owners {
    /// Of every scene: the section it belongs to plus one, 0 for none.
    section: Vec<usize>,
    /// Of every scene: it goes straight.
    straight: Vec<bool>,
}

impl Owners {
    /// The scenes section `k` owns that a machine reads.
    fn scenes(&self, k: usize) -> impl Iterator<Item = usize> + '_ {
        let all = self.section.iter().zip(&self.straight).enumerate();
        all.filter(move |(_, (s, straight))| **s == k && !**straight)
            .map(|(i, _)| i)
    }

    /// Their bytes in `stream`.
    fn bytes(&self, k: usize, stream: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for i in self.scenes(k) {
            out.extend_from_slice(scene_of(stream, i));
        }
        out
    }
}

fn scene_of(stream: &[u8], i: usize) -> &[u8] {
    let from = (i * SCENE_BYTES).min(stream.len());
    &stream[from..(from + SCENE_BYTES).min(stream.len())]
}

const NUMBERS: fn(Geometry) -> bool = |g| matches!(g, Geometry::Number(_));
/// Planes whose bytes are read as they stand, one after another.
const TEXTS: fn(Geometry) -> bool = |g| {
    matches!(
        g,
        Geometry::Text | Geometry::Table { .. } | Geometry::Record { .. }
    )
};
/// Planes whose bytes are read by their places in rows, which no address may
/// tear apart.
const ROWS: fn(Geometry) -> bool = |g| {
    matches!(
        g,
        Geometry::Number(_) | Geometry::Index { .. } | Geometry::Ink { .. }
    )
};

/// `plane` of a section that starts at `at`, for a lane that starts at
/// `from`.
fn moved(geometry: Geometry, at: usize, from: usize) -> Geometry {
    match geometry {
        Geometry::Number(n) if from < at => Geometry::Number(Number {
            offset: n.offset.saturating_add((at - from) as u32),
            ..n
        }),
        g => g.from(from.saturating_sub(at) as u64),
    }
}

impl Plan {
    /// Lay `content` out: open it when it is packed, find what already stands
    /// in `references` and in itself, find the plane of every section of the
    /// rest.
    ///
    /// # Errors
    ///
    /// [`VideoError::TooLong`].
    pub fn new(content: &[u8], references: &[&[u8]], care: Care) -> Result<Self, VideoError> {
        let references = &references[..references.len().min(MOST_REFERENCES)];
        let search = Search::new(content, references, care);
        let shown = crate::wide(search.spots.len(), care.threads, |k| {
            search.open(content, references, k)
        });
        search.plan(content, references, shown)
    }

    fn lay(
        content: &[u8],
        video: View<'_>,
        mut map: Map,
        references: &[&[u8]],
    ) -> Result<Self, VideoError> {
        let (len, shown) = (content.len() as u64, video.bytes.len() as u64);
        if len.max(shown) > MAX_CONTENT {
            return Err(VideoError::TooLong(len.max(shown)));
        }
        let mut stream = map.fresh(video.bytes);
        let mut planes = Self::planes(&stream, &video, &map);
        if planes
            .lanes
            .first()
            .is_some_and(|l| l.0 == 0 && NUMBERS(l.2))
            && !map.is_empty()
        {
            // Numbers are read by arithmetic on their neighbours, which no
            // address may tear apart: one or the other.
            if map.copied() * 2 >= shown {
                let plane = Plane {
                    geometry: planes.lanes[0].2,
                };
                planes.lanes[0].2 = plane.beside().geometry;
            } else {
                map = Map::default();
                stream = video.bytes.to_vec();
                planes = Self::planes(&stream, &video, &map);
            }
        }
        let (lanes, parts) = planes.lanes_and_parts(&stream);
        let near_there = lanes.first().is_some_and(|l| !NUMBERS(l.geometry));
        if !near_there {
            map.near.clear();
        }
        if stream.len() > ONE_PIECE {
            let mut left = NEAR as u64;
            map.near.retain(|n| {
                let whole = || shelf(references[n.source as usize - 1], video.inside).len();
                let len = if n.len > 0 { n.len } else { whole() as u64 };
                let fits = len <= left;
                left -= if fits { len } else { 0 };
                fits
            });
        }
        // Only the references a row names are named by the cover.
        let mut names: Vec<u32> = Vec::new();
        let sources = map.copies.iter().map(|c| c.source);
        let copies = video.originals.iter().map(|k| *k as u32 + 1);
        for s in sources
            .chain(map.near.iter().map(|n| n.source))
            .chain(copies)
        {
            if s > 0 && !names.contains(&s) {
                names.push(s);
            }
        }
        let renamed = |s: u32| {
            names
                .iter()
                .position(|n| *n == s)
                .map_or(0, |k| k as u32 + 1)
        };
        map.copies
            .iter_mut()
            .for_each(|c| c.source = renamed(c.source));
        map.near
            .iter_mut()
            .for_each(|n| n.source = renamed(n.source));
        let originals = video
            .originals
            .iter()
            .map(|k| renamed(*k as u32 + 1))
            .collect();
        let named = |k: &u32| *k as usize - 1;
        let known = if names.is_empty() || lanes.is_empty() {
            vec![Told::default(); lanes.len()]
        } else {
            let shelves: Vec<_> = names
                .iter()
                .map(|k| shelf(references[named(k)], video.inside))
                .collect();
            told(&map, &slices(&shelves), stream.len() as u64, &lanes, &parts)
                .ok_or(VideoError::Cover)?
        };
        let check = check_of(content);
        Ok(Self {
            object: Object {
                len,
                opened: video.opened,
                shown,
                check,
                references: names
                    .iter()
                    .map(|k| name(&video_root(references[named(k)])))
                    .collect(),
                inside: video.inside && !names.is_empty(),
                map,
                writing: Writing::Straight,
                bytes: Vec::new(),
                ends: Vec::new(),
            },
            stream,
            known,
            lanes,
            parts,
            originals,
        })
    }

    /// Who reads the scenes of `stream`, and on which plane.
    fn planes(stream: &[u8], video: &View<'_>, map: &Map) -> Planes {
        // Sections as they lie in the stream, where most of them is new.
        let places = map.places(video.bytes.len() as u64);
        let place = |v: usize| {
            let k = places.partition_point(|p| p.1 as usize + p.2 as usize <= v);
            places.get(k).map_or(stream.len(), |p| {
                p.0 as usize + v.saturating_sub(p.1 as usize)
            })
        };
        let mut sections: Vec<(usize, usize, Option<Plane>)> = Vec::new();
        for s in video.sections {
            let (from, to) = (place(s.from), place(s.from + s.len));
            if to - from >= 2 * SCENE_BYTES {
                let plane = if to - from == s.len {
                    s.plane
                } else {
                    s.plane.map(Plane::beside)
                };
                sections.push((from, to, plane));
            }
        }
        let count = stream.len().div_ceil(SCENE_BYTES);
        let mut owners = Owners {
            section: vec![0; count],
            straight: straight::scenes(stream),
        };
        for (k, s) in sections.iter().enumerate() {
            // A scene belongs to the section its middle lies in.
            let scene = |at: usize| ((at + SCENE_BYTES / 2) / SCENE_BYTES).min(count);
            let rows = s.2.is_some_and(|p| ROWS(p.geometry));
            for i in scene(s.0)..scene(s.1) {
                owners.section[i] = k + 1;
                owners.straight[i] &= !rows;
            }
        }
        let mut from = 0;
        let runs: Vec<(usize, usize)> = owners
            .straight
            .chunk_by(|a, b| a == b)
            .map(|r| (r.len(), usize::from(r[0])))
            .collect();
        for (n, even) in runs {
            if even == 1 && n < TOGETHER {
                owners.straight[from..from + n].fill(false);
            }
            from += n;
        }
        let mut lanes: Vec<(usize, usize, Geometry)> = Vec::new();
        for k in 0..=sections.len() {
            let Some(first) = owners.scenes(k).next() else {
                continue;
            };
            let first = first * SCENE_BYTES;
            let found = match k.checked_sub(1).map(|k| sections[k]) {
                Some((at, _, Some(p))) => Some(moved(p.geometry, at, first)),
                Some((at, to, None)) => {
                    // Of a film the heads alone are left to read, not its codes.
                    let left = owners.bytes(k, stream);
                    let codes = 2 * left.len() < to - at;
                    let read = if codes { &left } else { &stream[at..to] };
                    plane::find(read).map(|f| moved(f.0.geometry, at, first))
                }
                None => {
                    let read = owners.bytes(0, stream);
                    let of = if video.opened {
                        read.len()
                    } else {
                        stream.len()
                    };
                    let found = plane::find(&read).filter(|f| f.1 * read.len() >= NOTABLE * of);
                    // A little text may gain only with the bytes nearest to it.
                    let little = !map.near.is_empty() && stream.len() < NEAR;
                    let least = little.then_some(Geometry::Text);
                    found.map(|f| f.0.geometry).or(least)
                }
            };
            match found {
                // One machine reads what lies on one plane.
                Some(g) if !NUMBERS(g) => {
                    if let Some(l) = lanes.iter().find(|l| l.2 == g) {
                        let to = l.0;
                        owners
                            .section
                            .iter_mut()
                            .filter(|s| **s == k)
                            .for_each(|s| *s = to);
                    } else {
                        lanes.push((k, first, g));
                    }
                }
                Some(g) => lanes.push((k, first, g)),
                None => {
                    let all: Vec<usize> = owners.scenes(k).collect();
                    all.into_iter().for_each(|i| owners.straight[i] = true);
                }
            }
        }
        Planes { owners, lanes }
    }

    /// Whether `lanes[k]` reads the near bytes first.
    fn leans(lanes: &[Lane], k: usize) -> bool {
        !NUMBERS(lanes[k].geometry) && lanes[k].geometry == lanes[0].geometry
    }

    /// The bytes of lane `k`, their parts, and the setup of its machine.
    #[must_use]
    pub fn lane(&self, k: usize) -> (Vec<u8>, Vec<usize>, Setup<'_>) {
        let (mut bytes, mut parts, mut at) = (Vec::new(), Vec::new(), 0);
        for p in &self.parts {
            if p.lane == Some(k as u32) {
                bytes.extend_from_slice(&self.stream[at..at + p.len]);
                parts.push(p.len);
            }
            at += p.len;
        }
        if self.lanes[k].geometry == Geometry::Code {
            crate::branch::to_places(&mut bytes);
        }
        let (near, turns) = &self.known[k];
        let setup = Setup {
            geometry: self.lanes[k].geometry,
            haste: self.lanes[k].haste,
            near,
            turns,
        };
        (bytes, parts, setup)
    }

    /// The scenes of the stream lane `k` reads, in order.
    #[must_use]
    pub fn scenes(&self, k: usize) -> Vec<usize> {
        scenes_of(&self.parts, k)
    }

    /// Write lane `k`.
    ///
    /// # Errors
    ///
    /// What the machine refuses.
    pub fn write(&self, k: usize, watch: &mut dyn Watch) -> Result<Written, VideoError> {
        let (bytes, parts, setup) = self.lane(k);
        let mut watch = Placed {
            watch,
            scenes: &self.scenes(k),
        };
        Ok(machine::write(&bytes, &parts, setup, &mut watch)?)
    }

    /// Put the written lanes together. Where one gains nothing notable, its
    /// scenes go straight instead.
    #[must_use]
    pub fn finish(self, written: &[Written]) -> Object {
        let mut object = self.object;
        let mut names = vec![None; self.lanes.len()];
        let mut lanes = Vec::new();
        let mut gained = 0;
        for (k, w) in written.iter().enumerate().take(self.lanes.len()) {
            let of: usize = self
                .parts
                .iter()
                .filter(|p| p.lane == Some(k as u32))
                .map(|p| p.len)
                .sum();
            if w.bytes.len() * 100 <= of * (100 - NOTABLE) {
                names[k] = Some(lanes.len() as u32);
                lanes.push(self.lanes[k]);
                gained += of - w.bytes.len();
            }
        }
        // Nor does a machine for a hundredth of a closed film pay for its
        // time. An opened content has more machines to wait for: there every
        // byte counts, but for those that name the parts.
        let least = if object.opened {
            64 + 6 * self.parts.len()
        } else {
            self.stream.len() * NOTABLE / 100
        };
        if gained < least {
            lanes.clear();
        }
        // The near bytes go with the plane of the first lane.
        let leaning = names.first().is_some_and(|n| n.is_some());
        if !leaning && !object.map.near.is_empty() {
            lanes.clear();
            names.fill(None);
        }
        if lanes.is_empty() {
            if !object.map.near.is_empty() {
                object.map.near.clear();
                object.forget(&self.originals);
            }
            object.ends = straight_ends(self.stream.len());
            object.bytes = self.stream;
            return object;
        }
        let mut parts: Vec<Part> = Vec::new();
        // Of every lane: its next part, its next scene, its next byte.
        let mut next = vec![(0, 0, 0); self.lanes.len()];
        let mut at = 0;
        for p in &self.parts {
            let before = object.bytes.len();
            let lane = p.lane.and_then(|k| Some((k as usize, names[k as usize]?)));
            if let Some((k, name)) = lane {
                let (part, scene, byte) = &mut next[k];
                let stored = written[k].parts[*part];
                let scenes = p.len.div_ceil(SCENE_BYTES);
                let ends = &written[k].ends[*scene..*scene + scenes];
                object.ends.extend(ends.iter().map(|e| before + e - *byte));
                object
                    .bytes
                    .extend_from_slice(&written[k].bytes[*byte..*byte + stored]);
                (*part, *scene, *byte) = (*part + 1, *scene + scenes, *byte + stored);
                parts.push(Part {
                    len: p.len,
                    lane: Some(name),
                    stored,
                });
            } else {
                object
                    .ends
                    .extend(straight_ends(p.len).iter().map(|e| before + e));
                object.bytes.extend_from_slice(&self.stream[at..at + p.len]);
                match parts.last_mut() {
                    Some(l) if l.lane.is_none() => {
                        l.len += p.len;
                        l.stored += p.len;
                    }
                    _ => parts.push(Part {
                        len: p.len,
                        lane: None,
                        stored: p.len,
                    }),
                }
            }
            at += p.len;
        }
        object.writing = Writing::Difference { lanes, parts };
        object
    }
}

/// Which section every scene belongs to, and the lanes: section, first byte,
/// plane.
struct Planes {
    owners: Owners,
    lanes: Vec<(usize, usize, Geometry)>,
}

impl Planes {
    /// Cut long lanes into pieces and name the lane of every run of scenes.
    fn lanes_and_parts(&self, stream: &[u8]) -> (Vec<Lane>, Vec<Part>) {
        let mut lanes = Vec::new();
        // What the deep reader may still read: lanes and bytes.
        let mut deep = (MOST_DEEP, DEEP);
        // Of every section: its first lane, bytes a piece, bytes so far.
        let mut pieces = vec![None; self.owners.section.iter().max().map_or(1, |m| m + 1)];
        for &(k, _, geometry) in &self.lanes {
            let read: usize = self
                .owners
                .scenes(k)
                .map(|i| scene_of(stream, i).len())
                .sum();
            let pieces_of = read.div_ceil(PIECE);
            let deeply = matches!(geometry, Geometry::Text | Geometry::Table { .. })
                && pieces_of <= deep.0
                && read <= deep.1;
            let count = if deeply || read > ONE_PIECE {
                pieces_of
            } else {
                1
            };
            let each = read.div_ceil(count).div_ceil(SCENE_BYTES).max(1) * SCENE_BYTES;
            if lanes.len() + count > MOST_LANES {
                break;
            }
            pieces[k] = Some((lanes.len(), each, 0));
            let haste = if deeply {
                deep = (deep.0 - count, deep.1 - read);
                Haste::Deep
            } else {
                haste_for(read)
            };
            // A table without a separator is text to the deep reader.
            let geometry = match geometry {
                Geometry::Table { sep: 0 } if deeply => Geometry::Text,
                g => g,
            };
            lanes.extend((0..count).map(|p| Lane {
                geometry: geometry.from((p * each) as u64),
                haste,
            }));
        }
        let mut parts: Vec<Part> = Vec::new();
        for (i, (&k, &straight)) in self
            .owners
            .section
            .iter()
            .zip(&self.owners.straight)
            .enumerate()
        {
            let len = scene_of(stream, i).len();
            let lane = match &mut pieces[k] {
                Some((first, each, so_far)) if !straight => {
                    let lane = *first + *so_far / *each;
                    *so_far += len;
                    Some(lane as u32)
                }
                _ => None,
            };
            match parts.last_mut() {
                Some(p) if p.lane == lane => p.len += len,
                _ => parts.push(Part {
                    len,
                    lane,
                    stored: 0,
                }),
            }
        }
        (lanes, parts)
    }
}

fn scenes_of(parts: &[Part], k: usize) -> Vec<usize> {
    let (mut out, mut at) = (Vec::new(), 0);
    for p in parts {
        let n = p.len.div_ceil(SCENE_BYTES);
        if p.lane == Some(k as u32) {
            out.extend(at..at + n);
        }
        at += n;
    }
    out
}

/// Tells a watcher where in the stream a lane's scenes stand.
struct Placed<'a> {
    watch: &'a mut dyn Watch,
    scenes: &'a [usize],
}

impl Watch for Placed<'_> {
    fn scene(&mut self, scene: Scene<'_>) {
        let index = self.scenes.get(scene.index).copied().unwrap_or(scene.index);
        self.watch.scene(Scene { index, ..scene });
    }

    fn passed(&mut self, bytes: usize) {
        self.watch.passed(bytes);
    }
}

/// A reference as the video of a content sees it.
fn shelf(reference: &[u8], inside: bool) -> Cow<'_, [u8]> {
    if inside {
        unpack::shelf(reference).into()
    } else {
        reference.into()
    }
}

fn slices<'a>(shelves: &'a [Cow<'_, [u8]>]) -> Vec<&'a [u8]> {
    shelves.iter().map(|s| &**s).collect()
}

/// The haste and the plane, as the cover names them.
fn put_plane(out: &mut Vec<u8>, lane: Lane) {
    let plane = |id: u8| id | lane.haste.id() << 4;
    match lane.geometry {
        Geometry::Text => out.push(plane(0)),
        Geometry::Table { sep } => out.extend([plane(1), sep]),
        Geometry::Record { step, band } => {
            out.push(plane(2));
            put_varint(out, u64::from(step));
            put_varint(out, u64::from(band));
        }
        Geometry::Number(n) => {
            out.push(plane(3));
            put_varint(out, u64::from(n.row));
            out.push(
                n.width | (n.channels << 3) | (u8::from(n.swap) << 6) | (u8::from(n.signed) << 7),
            );
            put_varint(out, u64::from(n.offset));
            if n.row > 0 {
                put_varint(out, u64::from(n.phase));
            }
        }
        Geometry::Code => out.push(plane(4)),
        Geometry::Index { row, back } => {
            out.push(plane(5));
            put_varint(out, u64::from(row));
            put_varint(out, u64::from(back));
        }
        Geometry::Ink { width } => {
            out.push(plane(6));
            put_varint(out, u64::from(width));
        }
    }
}

fn read_plane(rest: &mut &[u8]) -> Option<Lane> {
    let small = |v: u64| u32::try_from(v).ok();
    let id = take(rest, 1)?[0];
    let geometry = match id & 15 {
        0 => Geometry::Text,
        1 => Geometry::Table {
            sep: take(rest, 1)?[0],
        },
        2 => Geometry::Record {
            step: small(take_varint(rest)?)?,
            band: small(take_varint(rest)?)?,
        },
        3 => {
            let row = small(take_varint(rest)?)?;
            let shape = take(rest, 1)?[0];
            Geometry::Number(Number {
                row,
                width: shape & 7,
                channels: (shape >> 3) & 7,
                swap: shape & 64 != 0,
                signed: shape & 128 != 0,
                offset: small(take_varint(rest)?)?,
                phase: if row > 0 {
                    small(take_varint(rest)?).filter(|p| *p < row)?
                } else {
                    0
                },
            })
        }
        4 => Geometry::Code,
        5 => Geometry::Index {
            row: small(take_varint(rest)?)?,
            back: small(take_varint(rest)?)?,
        },
        6 => Geometry::Ink {
            width: small(take_varint(rest)?)?,
        },
        _ => return None,
    };
    Some(Lane {
        geometry,
        haste: Haste::from_id(id >> 4)?,
    })
}

fn straight_ends(len: usize) -> Vec<usize> {
    (1..=len.div_ceil(SCENE_BYTES))
        .map(|i| (i * SCENE_BYTES).min(len))
        .collect()
}

impl Object {
    /// Take the QR video of `content` and write it as differences, or
    /// straight where nothing notable is gained. `references` are contents
    /// the reader also holds.
    ///
    /// # Errors
    ///
    /// [`VideoError::TooLong`] and what the machine refuses.
    pub fn make(
        content: &[u8],
        references: &[&[u8]],
        watch: &mut dyn Watch,
    ) -> Result<Self, VideoError> {
        Self::settle(content, references, Care::default(), &mut |plan| {
            (0..plan.lanes.len())
                .map(|k| plan.write(k, watch))
                .collect()
        })
    }

    /// [`Self::make`] with `care`, on as many processors as it names, watched
    /// by nobody.
    ///
    /// WIRING: a server and a desktop client write long contents with it.
    ///
    /// # Errors
    ///
    /// As [`Self::make`].
    pub fn make_wide(content: &[u8], references: &[&[u8]], care: Care) -> Result<Self, VideoError> {
        Self::settle(content, references, care, &mut |plan| {
            crate::wide(plan.lanes.len(), care.threads, |k| {
                plan.write(k, &mut Blind)
            })
            .into_iter()
            .collect()
        })
    }

    fn settle(
        content: &[u8],
        references: &[&[u8]],
        care: Care,
        write: &mut dyn FnMut(&Plan) -> Result<Vec<Written>, VideoError>,
    ) -> Result<Self, VideoError> {
        let plan = Plan::new(content, references, care)?;
        let written = write(&plan)?;
        let made = plan.finish(&written);
        if made.pays() {
            return Ok(made);
        }
        // Opening it gained nothing notable: the content stays packed.
        let closed = Care {
            closed: true,
            ..care
        };
        let plan = Plan::new(content, references, closed)?;
        let written = write(&plan)?;
        Ok(plan.finish(&written))
    }

    /// Name no reference that nothing leans on any more; `originals` are those
    /// its photographs do.
    fn forget(&mut self, originals: &[u32]) {
        let map = &mut self.map;
        let mut used: Vec<u32> = map.copies.iter().map(|c| c.source).collect();
        used.extend(map.near.iter().map(|n| n.source));
        used.extend(originals);
        let kept: Vec<u32> = (1..=self.references.len() as u32)
            .filter(|s| used.contains(s))
            .collect();
        let renamed = |s: u32| {
            kept.iter()
                .position(|k| *k == s)
                .map_or(0, |k| k as u32 + 1)
        };
        map.copies
            .iter_mut()
            .for_each(|c| c.source = renamed(c.source));
        map.near
            .iter_mut()
            .for_each(|n| n.source = renamed(n.source));
        self.references = kept
            .iter()
            .map(|s| self.references[*s as usize - 1])
            .collect();
        self.inside &= !self.references.is_empty();
    }

    /// Whether opening the content was worth it.
    #[must_use]
    pub fn pays(&self) -> bool {
        !self.opened || self.bytes.len() as u64 * 100 <= self.len * (100 - NOTABLE as u64)
    }

    /// Whether the content went to its QR video without the machine.
    ///
    /// Convenience: `crates/bud-qrv/tests/video.rs` asks it.
    #[must_use]
    pub fn is_straight(&self) -> bool {
        self.writing == Writing::Straight && !self.opened
    }

    /// Scenes of the video.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.shown.div_ceil(SCENE_BYTES as u64)
    }

    /// Whether `content` is the one that was written.
    #[must_use]
    pub fn is(&self, content: &[u8]) -> bool {
        content.len() as u64 == self.len && check_of(content) == self.check
    }

    /// Bytes no address covers.
    #[must_use]
    pub fn fresh(&self) -> u64 {
        self.shown - self.map.copied()
    }

    /// Whether it is what most short contents are, and one bit says it all: a
    /// text in one part, read by the deep reader.
    fn is_usual(&self) -> bool {
        match &self.writing {
            Writing::Straight => false,
            Writing::Difference { lanes, parts } => {
                *lanes == [USUAL] && matches!(parts[..], [Part { lane: Some(0), .. }])
            }
        }
    }

    /// The head of the reference scene: what the content leans on, how the
    /// machines were set up, and what must come out.
    fn cover(&self) -> Vec<u8> {
        let usual = self.is_usual();
        let mut out = MAGIC.to_vec();
        let differs = matches!(self.writing, Writing::Difference { .. });
        out.push(
            u8::from(self.opened)
                | u8::from(differs) << 1
                | u8::from(!self.references.is_empty()) << 2
                | u8::from(self.inside) << 3
                | u8::from(!self.map.is_empty()) << 4
                | u8::from(self.references.len() == 1) << 5
                | u8::from(usual) << 6,
        );
        put_varint(&mut out, self.shown);
        if self.opened {
            put_varint(&mut out, self.len);
        }
        out.extend_from_slice(&self.check[..held_by(self.len)]);
        if !self.references.is_empty() {
            if self.references.len() > 1 {
                put_varint(&mut out, self.references.len() as u64);
            }
            out.extend(self.references.iter().flatten());
        }
        if !self.map.is_empty() {
            out.extend(self.map.to_bytes(self.references.len()));
        }
        let Writing::Difference { lanes, parts } = &self.writing else {
            return out;
        };
        if usual {
            return out;
        }
        put_varint(&mut out, lanes.len() as u64);
        for &l in lanes {
            put_plane(&mut out, l);
        }
        put_varint(&mut out, parts.len() as u64);
        let last = parts.len().saturating_sub(1);
        for (k, p) in parts.iter().enumerate() {
            // The last part takes what is left.
            let scenes = if k < last {
                p.len.div_ceil(SCENE_BYTES) as u64
            } else {
                0
            };
            put_varint(&mut out, scenes << 1 | u64::from(p.lane.is_none()));
            if let Some(lane) = p.lane {
                if lanes.len() > 1 {
                    put_varint(&mut out, u64::from(lane));
                }
                if k < last {
                    put_varint(&mut out, p.stored as u64);
                }
            }
        }
        out
    }

    /// The bytes the network stores: the cover, then the differences.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.cover();
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Read a stored object. Nothing in it is trusted yet; [`Self::open`]
    /// holds the content to the video's root.
    ///
    /// # Errors
    ///
    /// [`VideoError::Cover`], [`VideoError::First`] and
    /// [`VideoError::TooLong`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VideoError> {
        if bytes.starts_with(&FIRST) {
            return Err(VideoError::First);
        }
        let mut rest = bytes;
        let mut object = Self::read_cover(&mut rest).ok_or(VideoError::Cover)?;
        match &object.writing {
            Writing::Straight if rest.len() as u64 != object.fresh() => {
                return Err(VideoError::Cover)
            }
            Writing::Straight => object.ends = straight_ends(rest.len()),
            Writing::Difference { lanes, .. } => {
                for l in lanes {
                    l.geometry.check()?;
                }
            }
        }
        object.bytes = rest.to_vec();
        Ok(object)
    }

    /// The cover at the start of `rest`, as an object without its scenes.
    fn read_cover(rest: &mut &[u8]) -> Option<Self> {
        if take(rest, 4)? != MAGIC {
            return None;
        }
        let kind = take(rest, 1)?[0];
        let flag = |k: u8| kind >> k & 1 == 1;
        if kind >> 7 != 0 || flag(6) && !flag(1) {
            return None;
        }
        let shown = take_varint(rest)?;
        let len = if flag(0) { take_varint(rest)? } else { shown };
        if len.max(shown) > MAX_CONTENT {
            return None;
        }
        let mut check = [0u8; 8];
        let held = held_by(len);
        check[..held].copy_from_slice(take(rest, held)?);
        let mut references: Vec<Name> = Vec::new();
        // One content has one cover: a single reference is not counted.
        let n = match (flag(2), flag(5)) {
            (true, true) => 1,
            (true, false) => {
                take_varint(rest).filter(|n| (2..=MOST_REFERENCES as u64).contains(n))?
            }
            (false, true) => return None,
            (false, false) => 0,
        };
        for _ in 0..n {
            references.push(take(rest, 8)?.try_into().ok()?);
        }
        let map = if flag(4) {
            Map::from_bytes(rest, references.len(), shown).filter(|m| !m.is_empty())?
        } else {
            Map::default()
        };
        let writing = if flag(6) {
            let len = usize::try_from(shown - map.copied()).ok()?;
            if len == 0 || len > PIECE {
                return None;
            }
            let part = Part {
                len,
                lane: Some(0),
                stored: rest.len(),
            };
            Writing::Difference {
                lanes: vec![USUAL],
                parts: vec![part],
            }
        } else if flag(1) {
            let w = Self::read_writing(rest, shown - map.copied())?;
            if matches!(&w, Writing::Difference { lanes, parts }
                if *lanes == [USUAL] && matches!(parts[..], [Part { lane: Some(0), .. }]))
            {
                return None;
            }
            w
        } else {
            Writing::Straight
        };
        Some(Self {
            len,
            opened: flag(0),
            shown,
            check,
            references,
            inside: flag(3),
            map,
            writing,
            bytes: Vec::new(),
            ends: Vec::new(),
        })
    }

    fn read_writing(rest: &mut &[u8], fresh: u64) -> Option<Writing> {
        let n = take_varint(rest).filter(|n| (1..=MOST_LANES as u64).contains(n))?;
        let lanes = (0..n)
            .map(|_| read_plane(rest))
            .collect::<Option<Vec<_>>>()?;
        let count = usize::try_from(take_varint(rest)?).ok()?;
        let scenes = usize::try_from(fresh.div_ceil(SCENE_BYTES as u64)).ok()?;
        if count == 0 || count > scenes {
            return None;
        }
        let mut left = usize::try_from(fresh).ok()?;
        let mut parts = Vec::with_capacity(count);
        let mut before = 0usize;
        for k in 0..count {
            let last = k + 1 == count;
            let v = take_varint(rest)?;
            let len = match (last, v >> 1) {
                (true, 0) => left,
                (false, n) => usize::try_from(n).ok()?.checked_mul(SCENE_BYTES)?,
                _ => return None,
            };
            left = left.checked_sub(len).filter(|_| len > 0)?;
            let (mut lane, mut stored) = (None, len);
            if v & 1 == 0 {
                let id = if lanes.len() > 1 {
                    take_varint(rest)?
                } else {
                    0
                };
                lane = Some(
                    u32::try_from(id)
                        .ok()
                        .filter(|l| (*l as usize) < lanes.len())?,
                );
                // The last part's bytes are known once the cover is read.
                stored = if last {
                    0
                } else {
                    usize::try_from(take_varint(rest)?).ok()?
                };
            }
            before = before.checked_add(stored)?;
            parts.push(Part { len, lane, stored });
        }
        let end = rest.len().checked_sub(before)?;
        let last = parts.last_mut()?;
        if last.lane.is_some() {
            last.stored = end;
        } else if end != 0 {
            return None;
        }
        // Every deep lane takes a copy of all the reader has read, and time.
        let deeply = |l: &Lane| l.haste == Haste::Deep;
        let read: usize = parts
            .iter()
            .filter(|p| p.lane.is_some_and(|l| deeply(&lanes[l as usize])))
            .map(|p| p.len)
            .sum();
        if lanes.iter().filter(|l| deeply(l)).count() > MOST_DEEP || read > DEEP {
            return None;
        }
        Some(Writing::Difference { lanes, parts })
    }

    /// Where the symbols of the difference video begin and end in
    /// [`Self::to_bytes`]: the first carries the cover and the first scenes,
    /// every other one what the next scenes add, as many whole scenes as fit.
    #[must_use]
    pub fn cuts(&self) -> Vec<(usize, usize)> {
        let cover = self.cover().len();
        let len = cover + self.ends.last().copied().unwrap_or(0).max(self.bytes.len());
        let mut ends = self.ends.iter().map(|e| cover + e).peekable();
        let (mut cuts, mut from) = (Vec::new(), 0);
        while from < len {
            let most = (from + MOST).min(len);
            let mut to = 0;
            while let Some(e) = ends.next_if(|e| *e <= most) {
                to = e;
            }
            // A scene longer than a symbol goes on in the next one.
            let to = if to > from { to } else { most };
            cuts.push((from, to));
            from = to;
        }
        cuts
    }

    /// The symbols' payloads of the difference video. The first is the
    /// reference: the cover and the first scenes, which have nothing before
    /// them. Together the payloads carry exactly [`Self::to_bytes`].
    #[must_use]
    pub fn frames(&self) -> Vec<Vec<u8>> {
        let bytes = self.to_bytes();
        let cuts = self.cuts();
        let count = cuts.len() as u64;
        cuts.iter()
            .zip(0..)
            .map(|(&(a, b), i)| difference_frame(&bytes[a..b], i, count))
            .collect()
    }

    /// Put an object together from the frames of a difference video, in any
    /// order, repeated or not.
    ///
    /// # Errors
    ///
    /// [`VideoError`] for a missing frame, two frames that disagree, or a
    /// cover that does not read.
    pub fn from_frames<'a>(
        payloads: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, VideoError> {
        let mut found = std::collections::BTreeMap::new();
        let mut count = 0;
        for p in payloads {
            let f = parse_frame(p)?;
            if f.kind == WHOLE || (f.index == 0) != (f.kind == REFERENCE) {
                return Err(VideoError::NotAFrame);
            }
            if count == 0 {
                count = f.count;
            }
            if f.count != count || *found.entry(f.index).or_insert(f.body) != f.body {
                return Err(VideoError::Conflict(f.index));
            }
        }
        let mut bytes = Vec::new();
        for i in 0..count.max(1) {
            let body = found.get(&i).ok_or(VideoError::Missing(i, count))?;
            bytes.extend_from_slice(body);
        }
        Self::from_bytes(&bytes)
    }

    /// Play the video and read the content from it. `references` holds at
    /// least the contents the cover names.
    ///
    /// # Errors
    ///
    /// [`VideoError::Reference`] when one is not there,
    /// [`VideoError::Mismatch`] when the video is not the one that was
    /// written, and what the machine refuses.
    pub fn open(
        &mut self,
        references: &[&[u8]],
        watch: &mut dyn Watch,
    ) -> Result<Vec<u8>, VideoError> {
        let play = Play::new(self, references)?;
        let lanes = (0..play.lanes.len())
            .map(|k| play.read(k, watch))
            .collect::<Result<Vec<_>, _>>()?;
        play.finish(self, lanes, 1)
    }

    /// [`Self::open`] on up to `threads` processors, watched by nobody.
    ///
    /// WIRING: a server and a desktop client read long contents with it.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_wide(
        &mut self,
        references: &[&[u8]],
        threads: usize,
    ) -> Result<Vec<u8>, VideoError> {
        let play = Play::new(self, references)?;
        let lanes = crate::wide(play.lanes.len(), threads, |k| play.read(k, &mut Blind));
        let lanes = lanes.into_iter().collect::<Result<Vec<_>, _>>()?;
        play.finish(self, lanes, threads)
    }
}

/// A lane of an object being read.
#[derive(Debug)]
pub struct Taken {
    /// Its machine.
    pub lane: Lane,
    /// What it reads and does not write.
    known: Told,
    /// Its parts: their bytes in the content, and in the object.
    pub parts: Vec<(usize, usize)>,
    /// Its differences.
    pub bytes: Vec<u8>,
    /// Its scenes in the stream.
    pub scenes: Vec<usize>,
}

/// An object being read.
#[derive(Debug)]
pub struct Play {
    /// What its photographs are copies of: the names, and the bytes.
    pub originals: Vec<(u32, Vec<u8>)>,
    shelves: Vec<Vec<u8>>,
    /// The lanes, each for a processor of its own.
    pub lanes: Vec<Taken>,
}

/// A lane read back, and where each scene's difference ends.
pub type Read = (Vec<u8>, Vec<usize>);

impl Play {
    /// Gather what `object` leans on.
    ///
    /// # Errors
    ///
    /// [`VideoError::Reference`] and [`VideoError::Cover`].
    pub fn new(object: &Object, references: &[&[u8]]) -> Result<Self, VideoError> {
        let mut shelves = Vec::new();
        let mut originals = Vec::new();
        let names: Vec<Name> = if object.references.is_empty() {
            Vec::new()
        } else {
            references.iter().map(|r| name(&video_root(r))).collect()
        };
        for id in &object.references {
            let at = names.iter().position(|r| r == id);
            let found = at.ok_or(VideoError::Reference(*id))?;
            shelves.push(shelf(references[found], object.inside).into_owned());
            if object.opened && unpack::is_picture(references[found]) {
                originals.push((short(*id), references[found].to_vec()));
            }
        }
        let known: Vec<&[u8]> = shelves.iter().map(Vec::as_slice).collect();
        let mut lanes = Vec::new();
        if let Writing::Difference { lanes: all, parts } = &object.writing {
            let told = told(&object.map, &known, object.fresh(), all, parts);
            let told = told.ok_or(VideoError::Cover)?;
            for ((k, &lane), known) in all.iter().enumerate().zip(told) {
                lanes.push(Taken {
                    lane,
                    known,
                    parts: Vec::new(),
                    bytes: Vec::new(),
                    scenes: scenes_of(parts, k),
                });
            }
            let mut at = 0usize;
            for p in parts {
                let end = at.checked_add(p.stored).ok_or(VideoError::Cover)?;
                let bytes = object.bytes.get(at..end).ok_or(VideoError::Cover)?;
                if let Some(l) = p.lane.and_then(|k| lanes.get_mut(k as usize)) {
                    l.parts.push((p.len, p.stored));
                    l.bytes.extend_from_slice(bytes);
                }
                at = end;
            }
        }
        Ok(Self {
            originals,
            shelves,
            lanes,
        })
    }

    /// The setup of lane `k`'s machine.
    #[must_use]
    pub fn setup(&self, k: usize) -> Setup<'_> {
        let l = &self.lanes[k];
        Setup {
            geometry: l.lane.geometry,
            haste: l.lane.haste,
            near: &l.known.0,
            turns: &l.known.1,
        }
    }

    /// Read lane `k`.
    ///
    /// # Errors
    ///
    /// What the machine refuses.
    pub fn read(&self, k: usize, watch: &mut dyn Watch) -> Result<Read, VideoError> {
        let l = &self.lanes[k];
        let mut watch = Placed {
            watch,
            scenes: &l.scenes,
        };
        Ok(machine::read(
            &l.bytes,
            &l.parts,
            self.setup(k),
            &mut watch,
        )?)
    }

    /// Put the lanes together, lay down what stands elsewhere, draw every
    /// scene of the content video and take the content from the symbols.
    ///
    /// # Errors
    ///
    /// [`VideoError::Mismatch`] when that is not the content that was
    /// written.
    pub fn finish(
        mut self,
        object: &mut Object,
        lanes: Vec<Read>,
        threads: usize,
    ) -> Result<Vec<u8>, VideoError> {
        let originals = std::mem::take(&mut self.originals);
        let originals: Vec<_> = originals.iter().map(|o| (o.0, o.1.as_slice())).collect();
        let video = self.join(object, lanes)?;
        let count = stacks(video.len());
        let read = crate::wide(count, threads, |k| read_stack(&video, k));
        let mut seen = Vec::with_capacity(video.len());
        for stack in read {
            seen.extend_from_slice(&stack?);
        }
        let content = if object.opened {
            unpack::close(&seen, &originals, threads)
        } else {
            Some(seen)
        };
        content.filter(|c| object.is(c)).ok_or(VideoError::Mismatch)
    }

    /// The content video: the lanes together, and what stands elsewhere in
    /// its places.
    ///
    /// # Errors
    ///
    /// [`VideoError::Cover`] when the object's numbers do not add up.
    pub fn join(self, object: &mut Object, mut lanes: Vec<Read>) -> Result<Vec<u8>, VideoError> {
        let mut stream = Vec::new();
        if let Writing::Difference { parts, .. } = &object.writing {
            stream.reserve(object.fresh() as usize);
            object.ends.clear();
            for (l, read) in self.lanes.iter().zip(&mut lanes) {
                if l.lane.geometry == Geometry::Code {
                    crate::branch::to_distances(&mut read.0);
                }
            }
            // Of every lane: its next byte, its next scene, its next stored
            // byte.
            let mut next = vec![(0, 0, 0); lanes.len()];
            let mut at = 0;
            for p in parts {
                let scenes = p.len.div_ceil(SCENE_BYTES);
                if let Some(k) = p.lane {
                    let (byte, scene, from) = &mut next[k as usize];
                    let (bytes, ends) = &lanes[k as usize];
                    let new = bytes.get(*byte..*byte + p.len).ok_or(VideoError::Cover)?;
                    stream.extend_from_slice(new);
                    let ends = ends.get(*scene..*scene + scenes).ok_or(VideoError::Cover)?;
                    object.ends.extend(ends.iter().map(|e| at + e - *from));
                    (*byte, *scene, *from) = (*byte + p.len, *scene + scenes, *from + p.stored);
                } else {
                    stream.extend_from_slice(&object.bytes[at..at + p.stored]);
                    object
                        .ends
                        .extend(straight_ends(p.len).iter().map(|e| at + e));
                }
                at += p.stored;
            }
        } else {
            stream.clone_from(&object.bytes);
        }
        if object.map.copies.is_empty() {
            return Ok(stream);
        }
        let shelves: Vec<&[u8]> = self.shelves.iter().map(Vec::as_slice).collect();
        let joined = object.map.join(&stream, &shelves, object.shown);
        joined.ok_or(VideoError::Cover)
    }
}

/// Work as a page hands it to another worker, which holds nothing else.
pub mod job {
    use super::{
        put_plane, put_varint, read_plane, read_scenes, take, take_varint, Lane, Plan, Play,
        Search, VideoError, SCENE_BYTES, STACK,
    };
    use crate::machine::{self, Setup, Turn, Watch};
    use crate::plane::Plane;
    use crate::unpack::{piece, Kind, Original, Originals, Pieces, Place, Section, Shown, Spot};

    fn head(kind: u8, setup: &Setup<'_>, parts: &[(usize, usize)]) -> Vec<u8> {
        let mut out = vec![kind];
        let lane = Lane {
            geometry: setup.geometry,
            haste: setup.haste,
        };
        put_plane(&mut out, lane);
        put_varint(&mut out, setup.near.len() as u64);
        out.extend_from_slice(setup.near);
        put_varint(&mut out, setup.turns.len() as u64);
        for t in setup.turns {
            put_varint(&mut out, t.at as u64);
            put_varint(&mut out, t.len as u64);
        }
        put_varint(&mut out, parts.len() as u64);
        for (len, stored) in parts {
            put_varint(&mut out, *len as u64);
            put_varint(&mut out, *stored as u64);
        }
        out
    }

    /// Lane `k` of a plan, to be written.
    #[must_use]
    pub fn to_write(plan: &Plan, k: usize) -> Vec<u8> {
        let (bytes, parts, setup) = plan.lane(k);
        let parts: Vec<_> = parts.into_iter().map(|p| (p, 0)).collect();
        let mut out = head(0, &setup, &parts);
        out.extend_from_slice(&bytes);
        out
    }

    /// Lane `k` of an object, to be read.
    #[must_use]
    pub fn to_read(play: &Play, k: usize) -> Vec<u8> {
        let mut out = head(1, &play.setup(k), &play.lanes[k].parts);
        out.extend_from_slice(&play.lanes[k].bytes);
        out
    }

    fn put_originals(out: &mut Vec<u8>, originals: &Originals<'_>) {
        put_varint(out, originals.len() as u64);
        for (name, bytes) in originals {
            put_varint(out, u64::from(*name));
            put_varint(out, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
    }

    fn take_originals<'a>(rest: &mut &'a [u8]) -> Option<Vec<(u32, &'a [u8])>> {
        let count = take_varint(rest).filter(|n| *n <= super::MOST_REFERENCES as u64)?;
        let one = |_| {
            let name = u32::try_from(take_varint(rest)?).ok()?;
            let len = usize::try_from(take_varint(rest)?).ok()?;
            Some((name, take(rest, len)?))
        };
        (0..count).map(one).collect()
    }

    /// Packed place `k` of `content`, to be opened beside `references`.
    #[must_use]
    pub fn to_open(search: &Search, content: &[u8], references: &[&[u8]], k: usize) -> Vec<u8> {
        let Some(s) = search.spots.get(k) else {
            return Vec::new();
        };
        let mut out = vec![2, u8::from(search.care.checked)];
        put_spot(&mut out, s);
        put_originals(&mut out, &search.beneath(references, k));
        out.extend_from_slice(s.held(content).unwrap_or_default());
        out
    }

    fn lane_of(plane: Plane) -> Lane {
        Lane {
            geometry: plane.geometry,
            haste: machine::Haste::None,
        }
    }

    fn put_spot(out: &mut Vec<u8>, s: &Spot) {
        let more = u8::from(s.plane.is_some()) << 3 | u8::from(s.original.is_some()) << 4;
        out.push(s.kind.mark(s.packed) as u8 | more);
        if let Some(plane) = s.plane {
            put_plane(out, lane_of(plane));
        }
        if let Some(o) = s.original {
            put_varint(out, u64::from(o.name) << 3 | u64::from(o.turn));
        }
        put_varint(out, s.inner.len() as u64);
        for i in &s.inner {
            put_varint(out, i.from as u64);
            put_varint(out, i.used as u64);
            put_spot(out, i);
        }
    }

    fn take_spot(rest: &mut &[u8], deep: u8) -> Option<Spot> {
        let head = take(rest, 1)?[0];
        let plane = if head & 8 == 0 {
            None
        } else {
            let geometry = read_plane(rest)?.geometry;
            Some(Plane { geometry })
        };
        let original = if head & 16 == 0 {
            None
        } else {
            let v = take_varint(rest)?;
            Some(Original {
                place: 0,
                name: u32::try_from(v >> 3).ok()?,
                turn: (v & 7) as u8,
            })
        };
        let mut inner = Vec::new();
        for _ in 0..take_varint(rest).filter(|_| deep < 8)? {
            let from = usize::try_from(take_varint(rest)?).ok()?;
            let used = usize::try_from(take_varint(rest)?).ok()?;
            let spot = take_spot(rest, deep + 1)?;
            inner.push(Spot { from, used, ..spot });
        }
        Some(Spot {
            from: 0,
            used: 0,
            packed: Kind::read(u64::from(head)).1,
            kind: Kind::read(u64::from(head)).0,
            inner,
            plane,
            original,
        })
    }

    /// A place of an opened content, to be packed again.
    #[must_use]
    pub fn to_close(place: &Place<'_>) -> Vec<u8> {
        let mut out = vec![3, place.kind.mark(place.packed) as u8];
        put_varint(&mut out, place.held);
        put_varint(&mut out, place.fix.len() as u64);
        out.extend_from_slice(place.fix);
        put_originals(&mut out, &place.needs());
        out.extend_from_slice(place.shown);
        out
    }

    /// Stack `k` of a content video, to be drawn and read.
    #[must_use]
    pub fn to_draw(video: &[u8], k: usize) -> Vec<u8> {
        let mut out = vec![4];
        put_varint(&mut out, (k * STACK) as u64);
        put_varint(&mut out, video.len().div_ceil(SCENE_BYTES) as u64);
        out.extend_from_slice(video.chunks(STACK * SCENE_BYTES).nth(k).unwrap_or_default());
        out
    }

    fn open(mut rest: &[u8]) -> Option<Vec<u8>> {
        let checked = take(&mut rest, 1)?[0] == 1;
        let spot = take_spot(&mut rest, 0)?;
        let of = take_originals(&mut rest)?;
        let shown = if checked {
            spot.open(rest, &of)
        } else {
            spot.show(rest, &of)
        };
        let Some(s) = shown else {
            return Some(vec![0]);
        };
        let mut out = vec![1];
        put_varint(&mut out, s.held);
        put_varint(&mut out, s.sections.len() as u64);
        for p in &s.sections {
            put_varint(&mut out, p.from as u64);
            put_varint(&mut out, (p.len as u64) << 1 | u64::from(p.plane.is_some()));
            if let Some(plane) = p.plane {
                put_plane(&mut out, lane_of(plane));
            }
        }
        put_varint(&mut out, s.corrections.len() as u64);
        out.extend_from_slice(&s.corrections);
        out.extend_from_slice(&s.bytes);
        Some(out)
    }

    /// Read the answer to [`to_open`]: `None` for a place that stays closed.
    ///
    /// # Errors
    ///
    /// [`VideoError::Cover`].
    pub fn opened(answer: &[u8]) -> Result<Option<Shown>, VideoError> {
        let mut rest = answer;
        let parsed = (|| {
            if take(&mut rest, 1)?[0] == 0 {
                return Some(None);
            }
            let held = take_varint(&mut rest)?;
            let mut sections = Vec::new();
            for _ in 0..take_varint(&mut rest)? {
                let from = usize::try_from(take_varint(&mut rest)?).ok()?;
                let v = take_varint(&mut rest)?;
                let geometry = if v & 1 == 1 {
                    Some(read_plane(&mut rest)?.geometry)
                } else {
                    None
                };
                sections.push(Section {
                    from,
                    len: usize::try_from(v >> 1).ok()?,
                    plane: geometry.map(|geometry| Plane { geometry }),
                });
            }
            let fix = take_varint(&mut rest)?;
            let corrections = take(&mut rest, usize::try_from(fix).ok()?)?.to_vec();
            Some(Some(Shown {
                bytes: rest.to_vec(),
                corrections,
                held,
                sections,
            }))
        })();
        parsed.ok_or(VideoError::Cover)
    }

    /// The job of one piece of a film or a photograph; `bytes` are the
    /// place's.
    #[must_use]
    pub fn to_piece(pieces: &Pieces, bytes: &[u8], k: usize) -> Vec<u8> {
        [&[5], pieces.job(bytes, k).as_slice()].concat()
    }

    fn close(mut rest: &[u8]) -> Option<Vec<u8>> {
        let kind = take(&mut rest, 1)?[0];
        let held = take_varint(&mut rest)?;
        let fix = usize::try_from(take_varint(&mut rest)?).ok()?;
        let fix = take(&mut rest, fix)?;
        let originals = take_originals(&mut rest)?;
        let place = Place {
            packed: Kind::read(u64::from(kind)).1,
            kind: Kind::read(u64::from(kind)).0,
            shown: rest,
            fix,
            held,
            originals: &originals,
            deep: 0,
        };
        place.close()
    }

    /// Do the work. A lane's answer: where the scenes' differences end, the
    /// bytes of each part, then the bytes themselves ([`answer`]). An opened
    /// place answers for [`opened`]; a packed place and a stack of scenes
    /// answer with their bytes.
    ///
    /// # Errors
    ///
    /// [`VideoError::Cover`] for a job that does not read, and what the
    /// machine refuses.
    pub fn work(job: &[u8], watch: &mut dyn Watch) -> Result<Vec<u8>, VideoError> {
        let mut rest = job;
        match job.first() {
            Some(2) => return open(&job[1..]).ok_or(VideoError::Cover),
            Some(3) => return close(&job[1..]).ok_or(VideoError::Mismatch),
            Some(5) => return piece(&job[1..]).ok_or(VideoError::Mismatch),
            Some(4) => {
                rest = &job[1..];
                let first = take_varint(&mut rest).ok_or(VideoError::Cover)?;
                let count = take_varint(&mut rest).ok_or(VideoError::Cover)?;
                return read_scenes(rest, first, count);
            }
            _ => {}
        }
        let parsed = (|| {
            let reads = take(&mut rest, 1)?[0] == 1;
            let lane = read_plane(&mut rest)?;
            let near = usize::try_from(take_varint(&mut rest)?).ok()?;
            let near = take(&mut rest, near)?;
            let mut pairs = || {
                let count = take_varint(&mut rest)?;
                let mut number = || usize::try_from(take_varint(&mut rest)?).ok();
                let mut out = Vec::new();
                for _ in 0..count {
                    out.push((number()?, number()?));
                }
                Some(out)
            };
            Some((reads, lane, near, pairs()?, pairs()?))
        })();
        let (reads, lane, near, turns, parts) = parsed.ok_or(VideoError::Cover)?;
        let turns: Vec<Turn> = turns
            .into_iter()
            .map(|(at, len)| Turn { at, len })
            .collect();
        let setup = Setup {
            geometry: lane.geometry,
            haste: lane.haste,
            near,
            turns: &turns,
        };
        let (bytes, stored, ends) = if reads {
            let (bytes, ends) = machine::read(rest, &parts, setup, watch)?;
            (bytes, Vec::new(), ends)
        } else {
            let parts: Vec<usize> = parts.iter().map(|s| s.0).collect();
            let w = machine::write(rest, &parts, setup, watch)?;
            (w.bytes, w.parts, w.ends)
        };
        let mut out = Vec::with_capacity(bytes.len() + 3 * ends.len() + 16);
        for list in [&ends, &stored] {
            put_varint(&mut out, list.len() as u64);
            list.iter().for_each(|&v| put_varint(&mut out, v as u64));
        }
        out.extend_from_slice(&bytes);
        Ok(out)
    }

    /// Read an answer: a lane written, or a lane read back.
    ///
    /// # Errors
    ///
    /// [`VideoError::Cover`].
    pub fn answer(mut rest: &[u8]) -> Result<machine::Written, VideoError> {
        let mut list = || {
            let n = take_varint(&mut rest)?;
            (0..n)
                .map(|_| usize::try_from(take_varint(&mut rest)?).ok())
                .collect::<Option<Vec<usize>>>()
        };
        let ends = list().ok_or(VideoError::Cover)?;
        let parts = list().ok_or(VideoError::Cover)?;
        Ok(machine::Written {
            bytes: rest.to_vec(),
            parts,
            ends,
        })
    }
}

/// Scenes of the content video that are drawn and read in one go: a
/// processor builds the symbol's layout once.
const STACK: usize = 256;

/// The stacks of a content video of `len` bytes.
#[must_use]
pub const fn stacks(len: usize) -> usize {
    len.div_ceil(STACK * SCENE_BYTES)
}

/// Draw stack `k` of a content video symbol by symbol and return what the
/// symbols say.
///
/// # Errors
///
/// [`VideoError::Missing`] for a symbol that names another place.
fn read_stack(video: &[u8], k: usize) -> Result<Vec<u8>, VideoError> {
    let count = video.len().div_ceil(SCENE_BYTES) as u64;
    let stack = video.chunks(STACK * SCENE_BYTES).nth(k).unwrap_or_default();
    read_scenes(stack, (k * STACK) as u64, count)
}

fn read_scenes(stack: &[u8], first: u64, count: u64) -> Result<Vec<u8>, VideoError> {
    let mut layouts = Layouts::default();
    let mut content = Vec::with_capacity(stack.len());
    for (scene, i) in scenes(stack).zip(first..) {
        let symbol = layouts.draw(&scene_frame(scene, i, count))?;
        let (seen, _) = layouts.read(&symbol)?;
        let f = parse_frame(&seen)?;
        if f.kind != WHOLE || f.index != i || f.count != count {
            return Err(VideoError::Missing(i, count));
        }
        content.extend_from_slice(f.body);
    }
    Ok(content)
}

/// Draw the symbols of a video's payloads.
///
/// # Errors
///
/// [`QrError::TooLong`] for a payload no symbol holds.
pub fn draw(payloads: &[Vec<u8>], layouts: &mut Layouts) -> Result<Vec<Symbol>, QrError> {
    payloads.iter().map(|p| layouts.draw(p)).collect()
}
