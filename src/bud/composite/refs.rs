//! Finding what a content repeats: of itself (`--dedup`) or of named public
//! objects (`--ref`). The content is cut at the content-defined chunk
//! boundaries; one chunk in sixteen, chosen by its digest, is an anchor
//! (digest to place). A chunk of the content that meets an anchor is
//! compared byte for byte and the match is grown both ways; a verified run
//! of at least 64 KiB becomes a copy, everything else is stored. Nothing is
//! copied on a digest alone.

use super::{CompositeError, MapPlan, MAP_FANOUT};
use crate::bud::reference::{ChunkCutter, CHUNK_MAX};
use crate::bud::registry::ObjectKey;
use crate::bud::stream::Reopen;
use bud_codec::MapWriter;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read};

/// One chunk in this many is an anchor, chosen by its digest.
const ANCHOR_EVERY: u64 = 16;

/// The most anchors the table holds.
const MAX_ANCHORS: usize = 4 << 20;

/// The shortest verified run that becomes a copy.
const MIN_RUN: u64 = 64 << 10;

/// Bytes compared at a time while a run grows.
const GROW_STEP: usize = 64 << 10;

/// Content read by position.
pub trait RandomRead {
    /// The content length.
    fn content_len(&self) -> u64;

    /// Fill `buf` from `pos`.
    ///
    /// # Errors
    ///
    /// The read failed or ran past the end.
    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl RandomRead for &[u8] {
    fn content_len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> io::Result<()> {
        let start =
            usize::try_from(pos).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let src = self
            .get(start..start.saturating_add(buf.len()))
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

/// A file read by position.
pub struct FileAt {
    file: std::fs::File,
    len: u64,
}

impl FileAt {
    /// The file at `path`.
    ///
    /// # Errors
    ///
    /// The file does not open.
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl RandomRead for FileAt {
    fn content_len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> io::Result<()> {
        use std::io::Seek;
        self.file.seek(io::SeekFrom::Start(pos))?;
        self.file.read_exact(buf)
    }
}

/// Where a copy's bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// An earlier stored stretch of the same content, at this content
    /// offset.
    Itself(u64),
    /// Named base `index` (its place among the references), at this offset.
    Base { index: usize, offset: u64 },
}

/// One piece of the content, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece {
    /// Stored: these bytes go into the parts (or the map's literals).
    Stored { at: u64, len: u64 },
    /// Copied from an origin.
    Copy { at: u64, len: u64, from: Origin },
}

/// What a content repeats, as pieces in order.
///
/// Convenience: the answer of `find_runs` and `layout_map`, which `src/bin/support/storage_refs.rs` calls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefLayout {
    /// The pieces, covering the content exactly once.
    pub pieces: Vec<Piece>,
    /// The content length.
    pub content_len: u64,
}

impl RefLayout {
    /// The bytes stored.
    #[must_use]
    pub fn stored(&self) -> u64 {
        self.pieces
            .iter()
            .map(|p| match p {
                Piece::Stored { len, .. } => *len,
                Piece::Copy { .. } => 0,
            })
            .sum()
    }

    /// The bytes copied from each named base, by its place.
    #[must_use]
    fn copied_from_bases(&self) -> BTreeMap<usize, u64> {
        let mut out = BTreeMap::new();
        for p in &self.pieces {
            if let Piece::Copy {
                len,
                from: Origin::Base { index, .. },
                ..
            } = p
            {
                *out.entry(*index).or_insert(0) += *len;
            }
        }
        out
    }

    /// The stored stretches in content order: `(content offset, len)`.
    #[must_use]
    pub fn stretches(&self) -> Vec<(u64, u64)> {
        self.pieces
            .iter()
            .filter_map(|p| match p {
                Piece::Stored { at, len } => Some((*at, *len)),
                Piece::Copy { .. } => None,
            })
            .collect()
    }

    /// The place in the stored stream of content offset `at`, which lies in
    /// a stored stretch.
    fn stored_offset(&self, at: u64) -> Option<u64> {
        let mut stored = 0u64;
        for (start, len) in self.stretches() {
            if at >= start && at < start + len {
                return Some(stored + (at - start));
            }
            stored += len;
        }
        None
    }
}

/// An anchor: where a chunk with this digest lies, and the stored stretch
/// that holds it when it is the content's own.
#[derive(Debug, Clone, Copy)]
struct Anchor {
    origin: Origin,
    len: u64,
    /// For the content's own anchors: the stretch `[start, end)` a run may
    /// grow within.
    bounds: (u64, u64),
}

fn chunk_digest(bytes: &[u8]) -> u64 {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut head = [0u8; 8];
    head.iter_mut().zip(digest).for_each(|(h, d)| *h = d);
    u64::from_le_bytes(head)
}

const fn is_anchor(digest: u64) -> bool {
    digest.is_multiple_of(ANCHOR_EVERY)
}

/// Every chunk of `source`: `(offset, bytes)` handed to `visit`.
fn for_each_chunk(
    source: &dyn Reopen,
    mut visit: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut reader = source.reopen()?;
    let mut buf = vec![0u8; 1 << 20];
    let mut chunk: Vec<u8> = Vec::with_capacity(CHUNK_MAX);
    let mut cutter = ChunkCutter::new();
    let mut at = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let mut data = buf.get(..n).unwrap_or_default();
        while !data.is_empty() {
            match cutter.next_cut(data) {
                Some(cut) => {
                    let (head, rest) = data.split_at(cut);
                    chunk.extend_from_slice(head);
                    visit(at, &chunk)?;
                    at += chunk.len() as u64;
                    chunk.clear();
                    data = rest;
                }
                None => {
                    chunk.extend_from_slice(data);
                    data = &[];
                }
            }
        }
    }
    if !chunk.is_empty() {
        visit(at, &chunk)?;
    }
    Ok(())
}

/// How far two runs stay equal going forward from `pa` and `pb`, at most
/// `limit` bytes.
fn grow_forward(
    a: &mut dyn RandomRead,
    pa: u64,
    b: &mut dyn RandomRead,
    pb: u64,
    limit: u64,
) -> io::Result<u64> {
    let mut x = vec![0u8; GROW_STEP];
    let mut y = vec![0u8; GROW_STEP];
    let mut done = 0u64;
    while done < limit {
        let step = usize::try_from((limit - done).min(GROW_STEP as u64)).unwrap_or(GROW_STEP);
        let (xs, ys) = window(&mut x, &mut y, step)?;
        a.read_at(pa + done, xs)?;
        b.read_at(pb + done, ys)?;
        match xs.iter().zip(ys.iter()).position(|(p, q)| p != q) {
            Some(i) => return Ok(done + i as u64),
            None => done += step as u64,
        }
    }
    Ok(done)
}

/// The first `n` bytes of both buffers. The run growers never ask for more
/// than the buffers hold; a larger window is an error, not a panic.
fn window<'a>(
    x: &'a mut [u8],
    y: &'a mut [u8],
    n: usize,
) -> io::Result<(&'a mut [u8], &'a mut [u8])> {
    match (x.get_mut(..n), y.get_mut(..n)) {
        (Some(xs), Some(ys)) => Ok((xs, ys)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a comparison window past its buffer",
        )),
    }
}

/// How far two runs stay equal going back from `pa` and `pb` (exclusive),
/// at most `limit` bytes.
fn grow_backward(
    a: &mut dyn RandomRead,
    pa: u64,
    b: &mut dyn RandomRead,
    pb: u64,
    limit: u64,
) -> io::Result<u64> {
    let mut x = vec![0u8; GROW_STEP];
    let mut y = vec![0u8; GROW_STEP];
    let mut done = 0u64;
    while done < limit {
        let step = (limit - done).min(GROW_STEP as u64);
        let n = usize::try_from(step).unwrap_or(GROW_STEP);
        let (xs, ys) = window(&mut x, &mut y, n)?;
        a.read_at(pa - done - step, xs)?;
        b.read_at(pb - done - step, ys)?;
        match xs
            .iter()
            .rev()
            .zip(ys.iter().rev())
            .position(|(p, q)| p != q)
        {
            Some(i) => return Ok(done + i as u64),
            None => done += step,
        }
    }
    Ok(done)
}

/// Find the verified runs `content` repeats of itself (when `itself`) and
/// of `refs`, read by position through `content_at` and `refs_at` and
/// streamed for chunking through `content` and `refs`.
///
/// # Errors
///
/// A read that fails.
pub fn find_runs(
    content: &dyn Reopen,
    content_at: &mut dyn RandomRead,
    refs: &[&dyn Reopen],
    refs_at: &mut [&mut dyn RandomRead],
    itself: bool,
) -> io::Result<RefLayout> {
    let mut anchors: BTreeMap<u64, Anchor> = BTreeMap::new();
    for (index, reference) in refs.iter().enumerate() {
        let ref_len = reference.content_len();
        for_each_chunk(*reference, |at, bytes| {
            let digest = chunk_digest(bytes);
            if is_anchor(digest) && anchors.len() < MAX_ANCHORS {
                anchors.entry(digest).or_insert(Anchor {
                    origin: Origin::Base { index, offset: at },
                    len: bytes.len() as u64,
                    bounds: (0, ref_len),
                });
            }
            Ok(())
        })?;
    }
    let total = content.content_len();
    let mut pieces = Vec::new();
    let mut covered = 0u64;
    // The content's own anchors wait until their stretch is stored.
    let mut pending: Vec<(u64, u64, u64)> = Vec::new();
    // The content's own anchors enter the table at once, bounded by the
    // open stretch; when the stretch closes they take its end, and those a
    // run swallowed leave.
    let flush = |pieces: &mut Vec<Piece>,
                 anchors: &mut BTreeMap<u64, Anchor>,
                 pending: &mut Vec<(u64, u64, u64)>,
                 from: u64,
                 to: u64| {
        if to > from {
            pieces.push(Piece::Stored {
                at: from,
                len: to - from,
            });
        }
        for (digest, at, len) in pending.drain(..) {
            let ours = anchors
                .get(&digest)
                .is_some_and(|a| a.origin == Origin::Itself(at));
            if !ours {
                continue;
            }
            if at + len <= to {
                if let Some(a) = anchors.get_mut(&digest) {
                    a.bounds = (from, to);
                }
            } else {
                anchors.remove(&digest);
            }
        }
    };
    for_each_chunk(content, |at, bytes| {
        let len = bytes.len() as u64;
        if at < covered {
            return Ok(());
        }
        let digest = chunk_digest(bytes);
        let found = anchors.get(&digest).copied().filter(|a| a.len == len);
        if let Some(anchor) = found {
            let (origin_at, ref_index) = match anchor.origin {
                Origin::Itself(o) => (o, None),
                Origin::Base { index, offset } => (offset, Some(index)),
            };
            let verified = match ref_index {
                None => {
                    let mut same_content: Vec<u8> = vec![0u8; bytes.len()];
                    content_at.read_at(origin_at, &mut same_content)?;
                    same_content == bytes
                }
                Some(i) => match refs_at.get_mut(i) {
                    Some(r) => {
                        let mut theirs = vec![0u8; bytes.len()];
                        r.read_at(origin_at, &mut theirs)?;
                        theirs == bytes
                    }
                    None => false,
                },
            };
            if verified {
                let (lo, hi) = anchor.bounds;
                let back_limit = (at - covered).min(origin_at - lo);
                // An own run's origin ends before the run starts; a base's
                // run grows to the end of the base.
                let fwd_limit = (total - at - len).min(hi.saturating_sub(origin_at + len));
                let fwd_limit = match ref_index {
                    None => fwd_limit.min(at.saturating_sub(origin_at + len)),
                    Some(_) => fwd_limit,
                };
                let (back, fwd) = match ref_index {
                    None => {
                        // Both sides of an own run read the content: a
                        // second handle is not needed, the reads are
                        // sequential pairs.
                        let back = grow_backward_self(content_at, at, origin_at, back_limit)?;
                        let fwd =
                            grow_forward_self(content_at, at + len, origin_at + len, fwd_limit)?;
                        (back, fwd)
                    }
                    Some(i) => {
                        let r = refs_at
                            .get_mut(i)
                            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                        let back = grow_backward(content_at, at, &mut **r, origin_at, back_limit)?;
                        let fwd = grow_forward(
                            content_at,
                            at + len,
                            &mut **r,
                            origin_at + len,
                            fwd_limit,
                        )?;
                        (back, fwd)
                    }
                };
                let start = at - back;
                let run = back + len + fwd;
                let overlaps = matches!(anchor.origin, Origin::Itself(o) if o + len + fwd > start);
                let from = match anchor.origin {
                    Origin::Itself(o) => Origin::Itself(o - back),
                    Origin::Base { index, offset } => Origin::Base {
                        index,
                        offset: offset - back,
                    },
                };
                if run >= MIN_RUN && !overlaps {
                    flush(&mut pieces, &mut anchors, &mut pending, covered, start);
                    pieces.push(Piece::Copy {
                        at: start,
                        len: run,
                        from,
                    });
                    covered = start + run;
                    return Ok(());
                }
            }
        }
        if itself && is_anchor(digest) && anchors.len() < MAX_ANCHORS {
            if let std::collections::btree_map::Entry::Vacant(slot) = anchors.entry(digest) {
                slot.insert(Anchor {
                    origin: Origin::Itself(at),
                    len,
                    bounds: (covered, u64::MAX),
                });
                pending.push((digest, at, len));
            }
        }
        Ok(())
    })?;
    flush(&mut pieces, &mut anchors, &mut pending, covered, total);
    Ok(RefLayout {
        pieces,
        content_len: total,
    })
}

fn grow_forward_self(c: &mut dyn RandomRead, pa: u64, pb: u64, limit: u64) -> io::Result<u64> {
    let mut x = vec![0u8; GROW_STEP];
    let mut y = vec![0u8; GROW_STEP];
    let mut done = 0u64;
    while done < limit {
        let step = usize::try_from((limit - done).min(GROW_STEP as u64)).unwrap_or(GROW_STEP);
        let (xs, ys) = window(&mut x, &mut y, step)?;
        c.read_at(pa + done, xs)?;
        c.read_at(pb + done, ys)?;
        match xs.iter().zip(ys.iter()).position(|(p, q)| p != q) {
            Some(i) => return Ok(done + i as u64),
            None => done += step as u64,
        }
    }
    Ok(done)
}

fn grow_backward_self(c: &mut dyn RandomRead, pa: u64, pb: u64, limit: u64) -> io::Result<u64> {
    let mut x = vec![0u8; GROW_STEP];
    let mut y = vec![0u8; GROW_STEP];
    let mut done = 0u64;
    while done < limit {
        let step = (limit - done).min(GROW_STEP as u64);
        let n = usize::try_from(step).unwrap_or(GROW_STEP);
        let (xs, ys) = window(&mut x, &mut y, n)?;
        c.read_at(pa - done - step, xs)?;
        c.read_at(pb - done - step, ys)?;
        match xs
            .iter()
            .rev()
            .zip(ys.iter().rev())
            .position(|(p, q)| p != q)
        {
            Some(i) => return Ok(done + i as u64),
            None => done += step,
        }
    }
    Ok(done)
}

/// A named base of a reference map: its key, its content digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedBase {
    /// Object key.
    pub key: ObjectKey,
    /// Content digest its record names.
    pub digest: [u8; 32],
}

/// The map of a layout. `parts` are the stored stream's parts of `span`
/// bytes in order (own objects); with no parts the stored stretches are the
/// map's literals, read from `content`. `refs` are the named bases by their
/// place in the layout's origins.
///
/// # Errors
///
/// [`CompositeError`] for more than 1 024 bases, a copy whose origin is not
/// stored, or a read that fails.
pub fn layout_map(
    layout: &RefLayout,
    content: &mut dyn RandomRead,
    parts: &[NamedBase],
    span: u64,
    refs: &[NamedBase],
) -> Result<MapPlan, CompositeError> {
    let io = |e: io::Error| CompositeError::Io(e.to_string());
    let used: BTreeMap<usize, u64> = layout.copied_from_bases();
    let mut keyed: BTreeMap<ObjectKey, ([u8; 32], bool)> = BTreeMap::new();
    for p in parts {
        keyed.insert(p.key, (p.digest, true));
    }
    for index in used.keys() {
        let r = refs.get(*index).ok_or(CompositeError::Inconsistent)?;
        keyed.entry(r.key).or_insert((r.digest, false));
    }
    if keyed.is_empty() || keyed.len() as u64 > MAP_FANOUT {
        return Err(CompositeError::TooLong);
    }
    let bases: Vec<ObjectKey> = keyed.keys().copied().collect();
    let digests: Vec<[u8; 32]> = keyed.values().map(|(d, _)| *d).collect();
    let place = |key: &ObjectKey| -> Result<u64, CompositeError> {
        bases
            .binary_search(key)
            .map(|p| p as u64)
            .map_err(|_| CompositeError::Inconsistent)
    };
    let mut writer = MapWriter::new(&digests)?;
    // A stored range `[s, s+len)` of the stored stream, as copies of parts.
    let copy_stored =
        |writer: &mut MapWriter, mut s: u64, mut len: u64| -> Result<(), CompositeError> {
            while len > 0 {
                let part = usize::try_from(s / span).map_err(|_| CompositeError::TooLong)?;
                let off = s % span;
                let take = len.min(span - off);
                let key = parts.get(part).ok_or(CompositeError::Inconsistent)?.key;
                writer.copy(place(&key)?, off, take, 0)?;
                s += take;
                len -= take;
            }
            Ok(())
        };
    let mut stored_at = 0u64;
    for piece in &layout.pieces {
        match *piece {
            Piece::Stored { at, len } => {
                if parts.is_empty() {
                    let mut done = 0u64;
                    let block = bud_codec::MAX_BLOCK_BYTES;
                    while done < len {
                        let take = (len - done).min(block);
                        let mut buf =
                            vec![0u8; usize::try_from(take).map_err(|_| CompositeError::TooLong)?];
                        content.read_at(at + done, &mut buf).map_err(io)?;
                        writer.literal(&buf)?;
                        done += take;
                    }
                } else {
                    copy_stored(&mut writer, stored_at, len)?;
                }
                stored_at += len;
            }
            Piece::Copy { len, from, .. } => match from {
                Origin::Itself(at) => {
                    let s = layout
                        .stored_offset(at)
                        .ok_or(CompositeError::Inconsistent)?;
                    copy_stored(&mut writer, s, len)?;
                }
                Origin::Base { index, offset } => {
                    let key = refs.get(index).ok_or(CompositeError::Inconsistent)?.key;
                    writer.copy(place(&key)?, offset, len, 0)?;
                }
            },
        }
    }
    let own: Vec<u16> = keyed
        .values()
        .enumerate()
        .filter(|(_, (_, own))| *own)
        .map(|(i, _)| u16::try_from(i).map_err(|_| CompositeError::TooLong))
        .collect::<Result<_, _>>()?;
    let (payload, content_len) = writer.finish()?;
    Ok(MapPlan {
        payload,
        content_len,
        bases,
        parts: own,
    })
}

/// Whether a map is used: it costs less than storing the content alone, or
/// the content does not fit one object.
#[must_use]
pub const fn map_pays(map_total: u64, standalone: u64, needs_parts: bool) -> bool {
    needs_parts || map_total < standalone
}

/// The stored stream of a layout: its stretches of a file, one after the
/// other, read from `start` for `len` bytes: one part of it.
pub struct Spliced {
    path: std::path::PathBuf,
    stretches: Vec<(u64, u64)>,
    start: u64,
    len: u64,
}

impl Spliced {
    /// Part `[start, start + len)` of the stored stream of `stretches` of
    /// the file at `path`.
    #[must_use]
    pub fn new(path: &std::path::Path, stretches: Vec<(u64, u64)>, start: u64, len: u64) -> Self {
        Self {
            path: path.to_path_buf(),
            stretches,
            start,
            len,
        }
    }
}

impl Reopen for Spliced {
    fn content_len(&self) -> u64 {
        self.len
    }

    fn reopen(&self) -> io::Result<Box<dyn Read + '_>> {
        use std::io::Seek;
        let mut readers: Vec<Box<dyn Read>> = Vec::new();
        let (mut skip, mut left) = (self.start, self.len);
        for (at, len) in &self.stretches {
            if left == 0 {
                break;
            }
            if skip >= *len {
                skip -= len;
                continue;
            }
            let take = (len - skip).min(left);
            let mut file = std::fs::File::open(&self.path)?;
            file.seek(io::SeekFrom::Start(at + skip))?;
            readers.push(Box::new(io::BufReader::new(file.take(take))));
            left -= take;
            skip = 0;
        }
        let empty: Box<dyn Read> = Box::new(io::empty());
        Ok(readers
            .into_iter()
            .fold(empty, |acc, next| Box::new(acc.chain(next))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn digest_of(bytes: &[u8]) -> [u8; 32] {
        crate::bud::content_id::ContentId::public(bytes).digest
    }

    #[test]
    fn a_repeat_inside_one_content_is_stored_once() {
        let a = noise(1 << 20, 1);
        let b = noise(100 << 10, 2);
        let content = [a.clone(), b, a].concat();
        let mut at: &[u8] = &content;
        let layout = find_runs(&content.as_slice(), &mut at, &[], &mut [], true).unwrap();
        let copied: u64 = layout
            .pieces
            .iter()
            .map(|p| match p {
                Piece::Copy {
                    len,
                    from: Origin::Itself(_),
                    ..
                } => *len,
                _ => 0,
            })
            .sum();
        assert!(copied >= (1 << 20) - CHUNK_MAX as u64, "copied {copied}");
        assert_eq!(layout.stored() + copied, content.len() as u64);
        // The stored stream is cut into parts; the map copies the repeat
        // from the part that holds its first occurrence.
        let span = 512 << 10;
        let stream: Vec<u8> = layout
            .stretches()
            .iter()
            .flat_map(|(at, len)| content[*at as usize..(*at + *len) as usize].to_vec())
            .collect();
        let parts: Vec<NamedBase> = stream
            .chunks(span as usize)
            .enumerate()
            .map(|(i, part)| NamedBase {
                key: [i as u8 + 1; 32],
                digest: digest_of(part),
            })
            .collect();
        let mut at: &[u8] = &content;
        let plan = layout_map(&layout, &mut at, &parts, span, &[]).unwrap();
        let slices: Vec<&[u8]> = stream.chunks(span as usize).collect();
        let back =
            bud_codec::map::decode_map_in_memory(&plan.payload, &slices, plan.content_len).unwrap();
        assert_eq!(back, content);
        assert_eq!(plan.parts.len(), parts.len());
    }

    #[test]
    fn an_explicit_reference_copies_only_verified_runs() {
        let base = noise(4 << 20, 3);
        let mut content = base[512 << 10..3584 << 10].to_vec();
        // One byte differs: the run stops there and starts again after it.
        content[1 << 20] ^= 0xFF;
        content.extend(noise(50 << 10, 4));
        let mut at: &[u8] = &content;
        let mut base_at: &[u8] = &base;
        let layout = find_runs(
            &content.as_slice(),
            &mut at,
            &[&base.as_slice()],
            &mut [&mut base_at],
            false,
        )
        .unwrap();
        let mut copied = 0u64;
        for piece in &layout.pieces {
            if let Piece::Copy {
                at,
                len,
                from: Origin::Base { offset, .. },
            } = *piece
            {
                assert!(len >= MIN_RUN);
                // Every copied byte is the base's byte at its origin.
                assert_eq!(
                    &content[at as usize..(at + len) as usize],
                    &base[offset as usize..(offset + len) as usize]
                );
                assert!(
                    !(at..at + len).contains(&(1 << 20)),
                    "the changed byte is never copied"
                );
                copied += len;
            }
        }
        assert!(copied > 2 << 20, "copied {copied}");
        // No parts: the stored bytes go in the map as literals.
        let refs = [NamedBase {
            key: [9; 32],
            digest: digest_of(&base),
        }];
        let mut at: &[u8] = &content;
        let plan = layout_map(&layout, &mut at, &[], 1 << 20, &refs).unwrap();
        assert!(plan.parts.is_empty());
        let back = bud_codec::map::decode_map_in_memory(&plan.payload, &[&base], plan.content_len)
            .unwrap();
        assert_eq!(back, content);
        // Unrelated content copies nothing.
        let other = noise(200 << 10, 5);
        let mut at: &[u8] = &other;
        let mut base_at: &[u8] = &base;
        let none = find_runs(
            &other.as_slice(),
            &mut at,
            &[&base.as_slice()],
            &mut [&mut base_at],
            false,
        )
        .unwrap();
        assert_eq!(none.stored(), other.len() as u64);
    }

    #[test]
    fn a_map_that_does_not_pay_is_not_used() {
        assert!(!map_pays(1_000, 900, false), "dearer than storing alone");
        assert!(!map_pays(900, 900, false), "no saving");
        assert!(map_pays(800, 900, false));
        assert!(
            map_pays(5_000, 900, true),
            "content past one object always maps"
        );
    }

    /// Nodes hold shares of objects, never their contents, so no node can
    /// say which public objects hold a given run: a content's references
    /// come only from the objects its uploader names and from the
    /// whole-object similarity index. Neither service answers a run lookup.
    #[test]
    fn reference_discovery_is_closed_on_testnet() {
        use crate::bud::rpc::{BUD_LOCAL_METHODS, BUD_RPC_METHODS};
        for method in BUD_RPC_METHODS.iter().chain(BUD_LOCAL_METHODS) {
            let lower = method.to_ascii_lowercase();
            assert!(
                !lower.contains("anchor") && !lower.contains("chunk") && !lower.contains("run"),
                "{method} would look a run up"
            );
        }
        assert!(BUD_RPC_METHODS.contains(&"bud_storageFindBase"));
        let mut index = crate::bud::reference::SketchIndex::default();
        let content = noise(1 << 20, 7);
        let sketch = crate::bud::reference::sketch(&content).unwrap();
        index.insert([9; 32], sketch);
        // The index answers whole objects, by a sketch of a whole content.
        assert_eq!(index.find(&sketch).first().map(|(k, _)| *k), Some([9; 32]));
    }
}
