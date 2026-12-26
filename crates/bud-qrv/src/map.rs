//! The scene map: which stretches of a content already stand somewhere, and
//! which windows the machine reads first.
//!
//! All scenes lie side by side, the new content's behind the ones both sides
//! already hold: the references and the content's own earlier scenes. A
//! stretch that stands there byte for byte is an address and nothing else;
//! only what is left goes to the machine. Finding the stretches takes one
//! pass at the speed of memory, so what B.U.D. already holds is neither
//! computed nor stored again.
//!
//! Nothing is made up on the way back. Every byte of [`Map::join`] is copied
//! from a reference, from the content itself or from the bytes that were new.

use crate::machine::{Turn, SCENE_BYTES as SCENE};
use crate::video::{put_varint as put, take_varint};
use std::collections::HashMap;

/// The bytes a trace is taken from.
const WINDOW: usize = 16;
/// A content of up to this many scenes leaves [`PARTS`] traces a scene, a
/// longer one leaves one.
const SMALL: usize = 4;
const PARTS: usize = 4;
/// The shortest stretch with an address of its own.
const SHORTEST: u64 = 48;
/// The shortest one the writer gives an address where a machine can read: a
/// shorter one costs the machine less than its address. The deep reader, who
/// reads texts, has the least use for one.
const READABLE: usize = 512;
const IN_TEXT: usize = 1_024;
/// And one in a reference, of which the machine reads less.
const LEANING: usize = 512;
/// The most copies and windows of one map.
const MOST_COPIES: usize = 1 << 16;
const MOST_NEAR: usize = 1 << 12;
/// The windows a writer looks for are together at most twice the new bytes
/// and this much more, and a reader accepts no more: the machine does not
/// read long to write little.
const SPARE: u64 = 8_192;
/// What a machine reads of a reference around a gap: so much before it, so
/// much behind it, and what stood in it where that is no more than this.
const BEFORE: usize = 512;
const BEHIND: usize = 64;
const OLD: usize = 4_096;
/// The last bytes before the gap it reads once more, right before the new
/// ones.
const AGAIN: usize = 128;
/// And so much for all gaps of one content.
const MOST_TURNS: usize = 1 << 20;
/// All of something, in the parts [`Shelves::stands`] counts.
pub const ALL: u32 = 1_024;

// --- traces -------------------------------------------------------------

/// The hash of the sixteen bytes at the start of `w`.
#[inline(always)]
fn window(w: &[u8; WINDOW]) -> u64 {
    let v = u128::from_le_bytes(*w);
    let a = (v as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let b = ((v >> 64) as u64)
        .wrapping_add(0x632B_E5AB)
        .wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
    let h = a ^ b;
    let h = (h ^ (h >> 29)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^ (h >> 32)
}

/// Every window of `content` in order: its hash.
#[inline(always)]
fn windows(content: &[u8]) -> impl Iterator<Item = u64> + '_ {
    content.array_windows::<WINDOW>().map(window)
}

/// What the scenes of a content leave behind: the smallest window hash of
/// each. Ten thousandths of the content find it again, wherever its scenes
/// moved to.
///
/// WIRING: the archive's index keeps them beside the content id.
#[must_use]
pub fn traces(content: &[u8]) -> Vec<u64> {
    let parts = if content.len() <= SMALL * SCENE {
        PARTS
    } else {
        1
    };
    let last = (content.len() + 1).saturating_sub(WINDOW);
    let mut out = Vec::new();
    for scene in (0..last).step_by(SCENE) {
        for k in 0..parts {
            let from = scene + k * SCENE / parts;
            let to = (scene + (k + 1) * SCENE / parts).min(last);
            let part = content.get(from..to + WINDOW - 1).unwrap_or_default();
            out.extend(windows(part).min());
        }
    }
    out
}

/// The traces of every content of an archive.
#[derive(Debug, Default)]
pub struct Traces {
    who: HashMap<u64, Vec<u32>>,
    /// How many traces every content left.
    left: HashMap<u32, usize>,
    /// One bit for every hash that may be there: most windows of a content
    /// end here.
    seen: Vec<u64>,
}

const SEEN: usize = 1 << 16;

impl Traces {
    /// Add a content by its place in the archive. A trace that eight
    /// contents already left says nothing about the ninth.
    pub fn add(&mut self, content: u32, traces: &[u64]) {
        self.seen.resize(SEEN, 0);
        *self.left.entry(content).or_default() += traces.len();
        for &t in traces {
            self.seen[(t >> 6) as usize & (SEEN - 1)] |= 1 << (t & 63);
            let who = self.who.entry(t).or_default();
            if who.len() < 8 && !who.contains(&content) {
                who.push(content);
            }
        }
    }

    /// The contents that left traces somewhere in this one, the one with the
    /// most first. A stretch that holds a whole scene of the archive holds
    /// its trace, so it is always found. One that shares neither a hundredth
    /// of this content nor a tenth of itself is no neighbour: laying the
    /// content beside it takes longer than it saves.
    #[must_use]
    pub fn nearest(&self, content: &[u8]) -> Vec<u32> {
        if self.seen.is_empty() {
            return Vec::new();
        }
        let mut found: Vec<u64> = windows(content)
            .filter(|t| self.seen[(t >> 6) as usize & (SEEN - 1)] >> (t & 63) & 1 == 1)
            .filter(|t| self.who.contains_key(t))
            .collect();
        found.sort_unstable();
        found.dedup();
        let mut count: HashMap<u32, u32> = HashMap::new();
        for c in found.iter().filter_map(|t| self.who.get(t)).flatten() {
            *count.entry(*c).or_default() += 1;
        }
        let scenes = content.len() / SCENE;
        let near = |&(c, n): &(u32, u32)| {
            let (n, left) = (n as usize, self.left.get(&c).copied().unwrap_or(0));
            n * 100 >= scenes || n * 10 >= left
        };
        let mut out: Vec<(u32, u32)> = count.into_iter().filter(near).collect();
        out.sort_by_key(|&(c, n)| (u32::MAX - n, c));
        out.into_iter().map(|(c, _)| c).collect()
    }
}

// --- map ----------------------------------------------------------------

/// `len` bytes of a source, laid down after `fresh` new bytes. Source 0 is
/// the content itself, as far as it is already whole; the references follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copy {
    /// New bytes before it.
    pub fresh: u64,
    /// Where it stands: 0 for the content itself, else a reference's place
    /// plus one.
    pub source: u32,
    /// The place in the source.
    pub at: u64,
    /// How long it is.
    pub len: u64,
}

/// Bytes of a reference the machine reads before the new ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Near {
    /// The reference's place plus one.
    pub source: u32,
    /// Where the window starts.
    pub at: u64,
    /// How long it is; nought for the whole reference, from its start.
    pub len: u64,
}

impl Near {
    fn of<'a>(&self, references: &[&'a [u8]]) -> Option<&'a [u8]> {
        if self.len > 0 {
            return piece(references, self.source, self.at, self.len);
        }
        let k = self.source.checked_sub(1).filter(|_| self.at == 0)?;
        references.get(k as usize).copied()
    }
}

/// Where the bytes of a content stand.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Map {
    /// Stretches that stand somewhere else.
    pub copies: Vec<Copy>,
    /// Windows the machine reads first.
    pub near: Vec<Near>,
}

/// Names a place by its distance from the end of the last row of the same
/// source: edits leave the rest of a content where it was. The source is
/// named only where it is another one than in the row before.
struct Rows {
    ends: Vec<u64>,
    last: u32,
}

impl Rows {
    fn new(references: usize) -> Self {
        Self {
            ends: vec![0; references + 1],
            last: u32::from(references > 0),
        }
    }

    fn write(&mut self, out: &mut Vec<u8>, source: u32, at: u64, len: u64) {
        let end = &mut self.ends[source as usize];
        let away = at.wrapping_sub(*end) as i64;
        let far = ((away << 1) ^ (away >> 63)) as u64;
        put(out, far << 1 | u64::from(source != self.last));
        if source != self.last {
            put(out, u64::from(source));
        }
        *end = at + len;
        self.last = source;
    }

    fn read(&mut self, b: &mut &[u8]) -> Option<(u32, u64)> {
        let v = take_varint(b)?;
        if v & 1 == 1 {
            let source = u32::try_from(take_varint(b)?).ok()?;
            if source == self.last {
                return None;
            }
            self.last = source;
        }
        let end = *self.ends.get(self.last as usize)?;
        let z = v >> 1;
        let at = end.checked_add_signed((z >> 1) as i64 ^ -((z & 1) as i64))?;
        Some((self.last, at))
    }
}

impl Map {
    /// Whether it says nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.copies.is_empty() && self.near.is_empty()
    }

    /// Bytes of the content that stand somewhere else.
    #[must_use]
    pub fn copied(&self) -> u64 {
        self.copies.iter().map(|c| c.len).sum()
    }

    /// The bytes of the map: the copies, then the windows, every number a
    /// varint. `references` is how many the object names.
    #[must_use]
    pub fn to_bytes(&self, references: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rows = Rows::new(references);
        put(&mut out, self.copies.len() as u64);
        for c in &self.copies {
            put(&mut out, c.fresh);
            rows.write(&mut out, c.source, c.at, c.len);
            put(&mut out, c.len - SHORTEST);
        }
        // A whole reference is named and no more.
        put(&mut out, self.near.len() as u64);
        for n in &self.near {
            put(&mut out, n.len);
            if n.len > 0 {
                rows.write(&mut out, n.source, n.at, n.len);
            } else {
                put(&mut out, u64::from(n.source));
            }
        }
        out
    }

    /// Read a map for `shown` bytes of content, `None` for one that breaks a
    /// rule: a copy may not reach past the bytes that are already whole.
    #[must_use]
    pub fn from_bytes(rest: &mut &[u8], references: usize, shown: u64) -> Option<Self> {
        let mut map = Self::default();
        let mut rows = Rows::new(references);
        let mut whole = 0u64;
        let n = take_varint(rest).filter(|&n| n <= MOST_COPIES as u64)?;
        for _ in 0..n {
            let fresh = take_varint(rest)?;
            let (source, at) = rows.read(rest)?;
            let len = take_varint(rest)?.checked_add(SHORTEST)?;
            let end = at.checked_add(len)?;
            whole = whole.checked_add(fresh)?;
            if source == 0 && end > whole {
                return None;
            }
            whole = whole.checked_add(len).filter(|&w| w <= shown)?;
            rows.ends[source as usize] = end;
            map.copies.push(Copy {
                fresh,
                source,
                at,
                len,
            });
        }
        let n = take_varint(rest).filter(|&n| n <= MOST_NEAR as u64)?;
        for _ in 0..n {
            let len = take_varint(rest)?;
            let (source, at) = if len > 0 {
                let (source, at) = rows.read(rest)?;
                *rows.ends.get_mut(source as usize)? = at.checked_add(len)?;
                (source, at)
            } else {
                (u32::try_from(take_varint(rest)?).ok()?, 0)
            };
            if source == 0 || source as usize > references {
                return None;
            }
            map.near.push(Near { source, at, len });
        }
        Some(map)
    }

    /// The windows one after another: what the machine reads before `new` new
    /// bytes. `None` where they are more than their budget.
    #[must_use]
    pub fn prime(&self, references: &[&[u8]], new: u64) -> Option<Vec<u8>> {
        let mut left = new.checked_mul(2)?.checked_add(SPARE)?;
        let mut out = Vec::new();
        for n in &self.near {
            let window = n.of(references)?;
            left = left.checked_sub(window.len() as u64)?;
            out.extend_from_slice(window);
        }
        Some(out)
    }

    /// What a machine reads before the first of the new bytes between two
    /// copies: in the reference, what stood in their place, with a little of
    /// what goes before it and after it; then, once more, what goes before.
    /// So it looks at every gap from both of its sides. Every turn names its
    /// place among the new bytes.
    #[must_use]
    pub fn turns(&self, references: &[&[u8]], new: u64) -> Option<(Vec<u8>, Vec<Turn>)> {
        let (mut out, mut turns) = (Vec::new(), Vec::new());
        let mut left = usize::try_from(new)
            .ok()?
            .saturating_mul(16)
            .min(MOST_TURNS)
            + SPARE as usize;
        let mut at = 0u64;
        let none = Copy {
            fresh: new - self.copies.iter().map(|c| c.fresh).sum::<u64>().min(new),
            source: 0,
            at: 0,
            len: 0,
        };
        let mut before = none;
        for c in self.copies.iter().chain([&none]) {
            let (a, b) = (before, *c);
            before = b;
            if b.fresh == 0 {
                continue;
            }
            let from = usize::try_from(at).ok()?;
            at += b.fresh;
            // Where the copy before ends and the one behind starts.
            let of = |c: Copy| references.get(c.source.checked_sub(1)? as usize).copied();
            let end = of(a).map(|r| (r, usize::try_from(a.at + a.len).unwrap_or(usize::MAX)));
            let start = of(b).map(|r| (r, usize::try_from(b.at).unwrap_or(usize::MAX)));
            let cut = |r: &'_ [u8], from: usize, to: usize| (from.min(r.len()), to.min(r.len()));
            let known = out.len();
            let mut add = |r: &[u8], from: usize, to: usize| {
                let (from, to) = cut(r, from, to);
                if from < to {
                    out.extend_from_slice(&r[from..to]);
                }
            };
            match (end, start) {
                (Some((r, e)), Some((_, s))) if a.source == b.source && s >= e && s - e <= OLD => {
                    add(r, e.saturating_sub(BEFORE), s.saturating_add(BEHIND));
                }
                (end, start) => {
                    if let Some((r, s)) = start {
                        add(r, s.saturating_sub(BEFORE), s.saturating_add(BEHIND));
                    }
                    if let Some((r, e)) = end {
                        add(r, e.saturating_sub(BEFORE), e.saturating_add(BEFORE));
                    }
                }
            }
            if let Some((r, e)) = end {
                add(r, e.saturating_sub(AGAIN), e);
            }
            let len = out.len() - known;
            if len > left {
                out.truncate(known);
                break;
            }
            left -= len;
            if len > 0 {
                turns.push(Turn { at: from, len });
            }
        }
        Some((out, turns))
    }

    /// The content again, `shown` bytes, from its new bytes and the
    /// references.
    #[must_use]
    pub fn join(&self, mut fresh: &[u8], references: &[&[u8]], shown: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(usize::try_from(shown).ok()?);
        for c in &self.copies {
            let (now, later) = fresh.split_at_checked(usize::try_from(c.fresh).ok()?)?;
            out.extend_from_slice(now);
            fresh = later;
            if c.source == 0 {
                let at = usize::try_from(c.at).ok()?;
                let end = at.checked_add(usize::try_from(c.len).ok()?)?;
                if end > out.len() {
                    return None;
                }
                out.extend_from_within(at..end);
            } else {
                out.extend_from_slice(piece(references, c.source, c.at, c.len)?);
            }
        }
        out.extend_from_slice(fresh);
        (out.len() as u64 == shown).then_some(out)
    }

    /// The new bytes of `content`: all that no address covers.
    #[must_use]
    pub fn fresh(&self, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len().saturating_sub(self.copied() as usize));
        let mut at = 0;
        for c in &self.copies {
            let end = at + c.fresh as usize;
            out.extend_from_slice(content.get(at..end).unwrap_or_default());
            at = end + c.len as usize;
        }
        out.extend_from_slice(content.get(at..).unwrap_or_default());
        out
    }

    /// Bytes of `from..to` that stand in a reference.
    #[must_use]
    pub fn leaning(&self, from: u64, to: u64) -> u64 {
        let mut at = 0;
        let mut out = 0;
        for c in &self.copies {
            let start = at + c.fresh;
            at = start + c.len;
            if c.source > 0 {
                out += at.min(to).saturating_sub(start.max(from));
            }
        }
        out
    }

    /// Make the bytes of `from..to` new again: a picture is read by
    /// arithmetic on its neighbours, which no address may tear apart.
    pub fn release(&mut self, from: u64, to: u64) {
        let mut at = 0;
        let mut whole = 0;
        let mut out = Vec::with_capacity(self.copies.len());
        for c in &self.copies {
            let start = at + c.fresh;
            at = start + c.len;
            for (a, b) in [(start, at.min(from)), (start.max(to), at)] {
                if b >= a + SHORTEST {
                    out.push(Copy {
                        fresh: a - whole,
                        at: c.at + (a - start),
                        len: b - a,
                        ..*c
                    });
                    whole = b;
                }
            }
        }
        self.copies = out;
    }

    /// Where the new bytes stand in the content: (new byte, content byte,
    /// length) of every stretch.
    #[must_use]
    pub fn places(&self, shown: u64) -> Vec<(u64, u64, u64)> {
        let (mut fresh, mut at, mut out) = (0, 0, Vec::new());
        for c in &self.copies {
            out.push((fresh, at, c.fresh));
            fresh += c.fresh;
            at += c.fresh + c.len;
        }
        out.push((fresh, at, shown.saturating_sub(at)));
        out.retain(|p| p.2 > 0);
        out
    }
}

fn piece<'a>(references: &[&'a [u8]], source: u32, at: u64, len: u64) -> Option<&'a [u8]> {
    let from = usize::try_from(at).ok()?;
    let end = from.checked_add(usize::try_from(len).ok()?)?;
    references
        .get(source.checked_sub(1)? as usize)?
        .get(from..end)
}

// --- laying a content over what is there --------------------------------

/// How many places with one window are tried.
const TRIES: usize = 8;

/// A window laid out for the search.
#[derive(Clone, Copy)]
struct Mark {
    check: u32,
    source: u32,
    at: u32,
    /// The mark before it with the same head, plus one.
    before: u32,
}

/// Windows of some contents, laid out for the search.
#[derive(Default)]
struct Layout {
    heads: Vec<u32>,
    marks: Vec<Mark>,
}

/// One window in so many is laid out, for so many bytes.
const fn every(total: usize) -> u64 {
    match total {
        0..=4_194_304 => 16,
        4_194_305..=67_108_864 => 64,
        _ => 128,
    }
}

impl Layout {
    /// Room for the marks of `total` bytes.
    fn new(total: usize) -> Self {
        let count = total / every(total) as usize;
        Self {
            heads: vec![0; (count + count / 2).max(1024).next_power_of_two()],
            marks: Vec::with_capacity(count + count / 8),
        }
    }

    #[inline(always)]
    fn add(&mut self, hash: u64, source: u32, at: u32) {
        let slots = self.heads.len() - 1;
        let head = &mut self.heads[(hash >> 8) as usize & slots];
        self.marks.push(Mark {
            check: (hash >> 32) as u32,
            source,
            at,
            before: *head,
        });
        *head = self.marks.len() as u32;
    }

    /// The places with one window, the latest first.
    #[inline(always)]
    fn places(&self, hash: u64) -> impl Iterator<Item = Mark> + '_ {
        let check = (hash >> 32) as u32;
        let slots = self.heads.len().wrapping_sub(1);
        let mut next = self
            .heads
            .get((hash >> 8) as usize & slots)
            .copied()
            .unwrap_or(0);
        std::iter::from_fn(move || {
            let mark = *self.marks.get(next.checked_sub(1)? as usize)?;
            next = mark.before;
            Some(mark)
        })
        .take(4 * TRIES)
        .filter(move |m| m.check == check)
        .take(TRIES)
    }
}

/// How far `a` and `b` agree from their starts.
fn along(a: &[u8], b: &[u8]) -> usize {
    let (front, behind) = (a.as_chunks::<32>().0, b.as_chunks::<32>().0);
    let same = front.iter().zip(behind).take_while(|(x, y)| x == y).count() * 32;
    let (a, b) = (&a[same..], &b[same..]);
    same + a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// And how far backwards from their ends.
fn back(a: &[u8], b: &[u8]) -> usize {
    let same = a
        .rchunks_exact(32)
        .zip(b.rchunks_exact(32))
        .take_while(|(x, y)| x == y)
        .count()
        * 32;
    let (a, b) = (&a[..a.len() - same], &b[..b.len() - same]);
    let rest = a.iter().rev().zip(b.iter().rev());
    same + rest.take_while(|(x, y)| x == y).count()
}

/// The contents a new one may lean on, side by side and ready to be asked.
pub struct Shelves<'a> {
    /// The contents; a map's source is a place here plus one.
    pub contents: Vec<&'a [u8]>,
    layout: Layout,
    /// One window in so many is laid out.
    every: u64,
}

impl std::fmt::Debug for Shelves<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} contents, {} marks",
            self.contents.len(),
            self.layout.marks.len()
        )
    }
}

impl<'a> Shelves<'a> {
    /// Lay `contents` out.
    #[must_use]
    pub fn new(contents: Vec<&'a [u8]>) -> Self {
        // Places are 32 bit numbers.
        let fits = contents.iter().all(|c| u32::try_from(c.len()).is_ok());
        let contents = if fits { contents } else { Vec::new() };
        let total = contents.iter().map(|c| c.len()).sum();
        let mut layout = Layout::new(total);
        let every = every(total);
        for (c, i) in contents.iter().zip(1u32..) {
            for (h, at) in windows(c).zip(0u32..) {
                if h & (every - 1) == 0 {
                    layout.add(h, i, at);
                }
            }
        }
        Self {
            contents,
            layout,
            every,
        }
    }

    /// How much of `bytes` stands in the contents, by its marks: of [`ALL`].
    #[must_use]
    pub fn stands(&self, bytes: &[u8]) -> u32 {
        if self.contents.is_empty() {
            return 0;
        }
        let (mut all, mut there) = (0usize, 0usize);
        for h in windows(bytes).filter(|h| h & (self.every - 1) == 0) {
            all += 1;
            there += usize::from(self.layout.places(h).next().is_some());
        }
        (there * ALL as usize / all.max(1)) as u32
    }

    /// Lay `content` over the contents and, with `own`, over its own earlier
    /// bytes. The bytes no copy covers are new; the machine still writes
    /// them. `even` says of every scene that no machine shortens it: there a
    /// short address pays too.
    #[must_use]
    pub fn cut(&self, content: &[u8], own: bool, even: &[bool]) -> Map {
        let mut map = Map::default();
        if u32::try_from(content.len()).is_err() || (self.contents.is_empty() && !own) {
            return map;
        }
        let readable = if crate::plane::is_text_in(content) {
            IN_TEXT
        } else {
            READABLE
        };
        let mut mine = Layout::new(if own { content.len() } else { 0 });
        // The finer of the two nets decides where to look.
        let step = if self.contents.is_empty() {
            every(content.len())
        } else if own {
            self.every.min(every(content.len()))
        } else {
            self.every
        };
        let (mut p, mut whole) = (0usize, 0usize);
        while p + WINDOW <= content.len() && map.copies.len() < MOST_COPIES {
            let Some((h, away)) = windows(&content[p..])
                .zip(0usize..)
                .find(|(h, _)| h & (step - 1) == 0)
            else {
                break;
            };
            p += away;
            // Where in the content, which source, where there, how long.
            let mut best = (0, 0, 0, 0);
            for m in self.layout.places(h).chain(mine.places(h)) {
                let at = m.at as usize;
                let (source, end) = match m.source.checked_sub(1) {
                    Some(k) => (self.contents[k as usize], self.contents[k as usize].len()),
                    None => (content, p),
                };
                let ahead = along(&content[p..], &source[at..end]);
                if ahead < WINDOW {
                    continue;
                }
                // A copy of the content itself ends before it starts, so it
                // is no longer than the way back to it. Looking further back
                // would only move its end to before this window, the search
                // with it, and read a long row of one word again and again.
                let first = if m.source == 0 { whole.max(at) } else { whole };
                let behind = back(&content[first..p], &source[..at]);
                let (from, len) = (at - behind, behind + ahead);
                let len = if m.source == 0 {
                    len.min(p - behind - from)
                } else {
                    len
                };
                if len > best.3 {
                    best = (p - behind, m.source, from, len);
                }
            }
            if own {
                mine.add(h, 0, p as u32);
            }
            let least = match even.get(p / SCENE) {
                Some(true) => SHORTEST as usize,
                _ if best.1 > 0 => LEANING,
                _ => readable,
            };
            if best.3 >= least {
                map.copies.push(Copy {
                    fresh: (best.0 - whole) as u64,
                    source: best.1,
                    at: best.2 as u64,
                    len: best.3 as u64,
                });
                whole = best.0 + best.3;
                p = whole;
            } else {
                p += 1;
            }
        }
        if !self.contents.is_empty() {
            map.near = self.near(&map.fresh(content));
        }
        map
    }

    /// What the machine reads first. A source that has a sixteenth of its marks
    /// in common with the new bytes is an earlier or a sister version of them: it
    /// is read whole, the one with the most in common first, while the budget
    /// lasts. A scene that stands much nearer to another source gets a window of
    /// that one: where the most marks agree on one distance, and 128 bytes on
    /// both sides; the strongest windows first.
    fn near(&self, fresh: &[u8]) -> Vec<Near> {
        if fresh.is_empty() {
            return Vec::new();
        }
        let layout = &self.layout;
        let count = self.contents.len() + 1;
        let size = |i: u32| self.contents[i as usize - 1].len();
        let every = self.every - 1;
        let mut left = 2 * fresh.len() + SPARE as usize;
        let mut own = vec![0usize; count];
        for m in &layout.marks {
            own[m.source as usize] += 1;
        }
        let mut mine: Vec<(u64, u32)> = windows(fresh)
            .zip(0u32..)
            .filter(|(h, _)| h & every == 0)
            .collect();
        let mut common = vec![0usize; count];
        mine.sort_unstable();
        let mut last = None;
        for &(h, _) in &mine {
            if last.replace(h) != Some(h) {
                let mut seen = [0u32; TRIES];
                for (k, m) in layout.places(h).enumerate() {
                    if m.source > 0 && !seen[..k].contains(&m.source) {
                        common[m.source as usize] += 1;
                    }
                    seen[k] = m.source;
                }
            }
        }
        mine.sort_unstable_by_key(|m| m.1);
        let mut order: Vec<u32> = (1..count as u32).collect();
        order.sort_by_key(|&i| (usize::MAX - common[i as usize], i));
        let mut whole = vec![false; count];
        // How strong, which source, from, to.
        let mut all: Vec<(usize, u32, usize, usize)> = Vec::new();
        for i in order {
            let k = i as usize;
            if common[k] > 0 && 16 * common[k] >= own[k] && size(i) <= left {
                left -= size(i);
                whole[k] = true;
                all.push((usize::MAX, i, 0, size(i)));
            }
        }
        let mut rest = mine.as_slice();
        for start in (0..fresh.len()).step_by(SCENE) {
            let end = (start + SCENE).min(fresh.len());
            let n = rest.partition_point(|m| (m.1 as usize) < end);
            let (here, later) = rest.split_at(n);
            rest = later;
            let mut away: Vec<(u32, i64)> = Vec::new();
            for &(h, p) in here {
                let of = layout.places(h).filter(|m| m.source > 0);
                away.extend(of.map(|m| (m.source, i64::from(m.at) - i64::from(p))));
            }
            away.sort_unstable();
            // The most marks within 96 bytes of one distance: in the sources
            // that are read whole, and in the others.
            let (mut best, mut j) = ([(0, 0); 2], 0);
            for i in 0..away.len() {
                j = j.max(i);
                while j < away.len() && away[j].0 == away[i].0 && away[j].1 - away[i].1 <= 96 {
                    j += 1;
                }
                let b = &mut best[usize::from(whole[away[i].0 as usize])];
                if j - i > b.1 - b.0 {
                    *b = (i, j);
                }
            }
            let [other, read] = best.map(|b| b.1 - b.0);
            if other > 2 * read {
                let (i, d) = away[best[0].0 + other / 2];
                let edge = |x: i64| x.clamp(0, size(i) as i64) as usize;
                all.push((
                    other,
                    i,
                    edge(start as i64 + d - 128),
                    edge(end as i64 + d + 128),
                ));
            }
        }
        all.sort_by_key(|w| (usize::MAX - w.0, w.1, w.2));
        all.retain(|w| {
            let fits = w.0 == usize::MAX || w.3 - w.2 <= left;
            if fits && w.0 != usize::MAX {
                left -= w.3 - w.2;
            }
            fits
        });
        // The nearest source comes last, right before the new bytes.
        all.sort_by_key(|w| {
            if w.0 == usize::MAX {
                (common[w.1 as usize], w.1, 0)
            } else {
                (0, w.1, w.2)
            }
        });
        let mut out: Vec<(u32, usize, usize)> = Vec::new();
        for (_, i, a, b) in all {
            match out.last_mut() {
                Some(l) if l.0 == i && a <= l.2 => l.2 = l.2.max(b),
                _ if a < b => out.push((i, a, b)),
                _ => {}
            }
        }
        out.truncate(MOST_NEAR);
        out.into_iter()
            .map(|(source, a, b)| Near {
                source,
                at: a as u64,
                len: if b - a == size(source) {
                    0
                } else {
                    (b - a) as u64
                },
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A period too short for an address where a machine can read, and then
    /// a scene where any address pays: the search never goes back.
    #[test]
    fn a_short_period_before_an_even_scene_is_laid_out() {
        let mut x = 7u32;
        let word: Vec<u8> = (0..60)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[1]
            })
            .collect();
        for scenes in [2, 200] {
            let content = word.repeat(scenes * SCENE / word.len());
            let mut even = vec![false; scenes];
            even[scenes - 1] = true;
            let map = Shelves::new(Vec::new()).cut(&content, true, &even);
            let fresh = map.fresh(&content);
            assert!(fresh.len() < content.len());
            let back = map.join(&fresh, &[], content.len() as u64);
            assert_eq!(back, Some(content));
        }
    }
}
