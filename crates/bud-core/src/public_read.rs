//! Any range of a public object's content, read from the segments that hold
//! it: what a player seeks in and what a gateway serves of content too long
//! to hold.
//!
//! A raw object's range is in its payload as it stands. A block frame's is
//! in the blocks that cover it. A map's is in its literals and in the ranges
//! of its bases, read the same way. Every other coding is one block of at
//! most [`bud_codec::MAX_BLOCK_BYTES`], decoded whole and kept.
//!
//! Each segment is held to the object's commitment before a byte of it is
//! used, so a range is made of committed bytes. The digest of the whole
//! content cannot be checked on a range; a reader of the whole checks it
//! with [`PublicContent::copy_to`].

use super::bof1::Header;
use super::composite::ObjectAt;
use super::content_id::{ContentId, ContentIdKind, PublicHasher};
use super::film::{straight_bytes, Straight};
use super::ids::ObjectKey;
use super::pipeline::ObjectRecord;
use super::segment::Segmentation;
use bud_codec::{CodecError, MapEntry, BLOCK_FRAME, MAX_BLOCK_BYTES, QRV, REFERENCE_MAP};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::Arc;

/// Maps over maps a reader follows: a composite has at most two levels, and
/// a part may itself be a map over what it repeats.
const MAX_DEPTH: u8 = 4;
/// Verified segments kept, over all objects of one reader.
const KEPT_SEGMENTS: usize = 3;
/// Decoded blocks kept.
const KEPT_BLOCKS: usize = 2;
/// Objects whose layout is kept.
const KEPT_OBJECTS: usize = 64;
/// The most entries of a map a reader indexes.
const MAX_ENTRIES: usize = 1 << 20;
/// Bytes read at a time by [`PublicContent::copy_to`].
const COPY_BYTES: usize = 1 << 20;
/// `block_bytes(u32)` after the frame's two leading bytes.
const FRAME_HEAD: u64 = 6;
/// `codec(u16) len(u32)` before each block.
const BLOCK_HEAD: u64 = 6;

/// Where records and verified segments come from.
pub trait PublicObjects {
    /// The live object at `key`: its record, and its bases when it is a map
    /// or a derivative, in the chain's order.
    ///
    /// # Errors
    ///
    /// The object is unknown, not live or not agreed on.
    fn record(&mut self, key: &ObjectKey) -> Result<(ObjectRecord, Vec<ObjectKey>), String>;

    /// Segment `index` of `record`'s object, held to its commitment.
    ///
    /// # Errors
    ///
    /// Too few symbols, or none that verifies.
    fn segment(&mut self, record: &ObjectRecord, index: u64) -> Result<Vec<u8>, String>;
}

/// Where a stretch of a map's content is.
#[derive(Debug, Clone, Copy)]
enum Stretch {
    /// In a base's content.
    Copy { base: usize, offset: u64, hint: u64 },
    /// In the map's payload, coded.
    Literal { codec: u16, at: u64, coded: u64 },
}

/// How an object's content is laid in its payload.
enum Coding {
    Raw,
    /// Blocks of this many content bytes.
    Blocks(u64),
    /// Stretches by where they start.
    Map {
        stretches: Vec<(u64, Stretch)>,
        bases: Vec<(ObjectKey, [u8; 32])>,
    },
    /// One block with this codec.
    Whole(u16),
    /// A QR video: the bytes that stand in it as they are.
    Film(Vec<Straight>),
}

struct Opened {
    record: ObjectRecord,
    seg: Segmentation,
    header: Header,
    /// Where the payload starts in the object.
    payload: u64,
    bases: Vec<ObjectKey>,
    coding: Coding,
}

type BlockKey = (ObjectKey, u64);

/// A reader of public content over `S`.
pub struct PublicContent<S> {
    source: S,
    objects: BTreeMap<ObjectKey, Arc<Opened>>,
    /// Payload positions of block heads found so far, by object: entry `i`
    /// is block `i`'s.
    heads: BTreeMap<ObjectKey, Vec<u64>>,
    segments: VecDeque<(BlockKey, Arc<Vec<u8>>)>,
    blocks: VecDeque<(BlockKey, Arc<Vec<u8>>)>,
}

/// The bytes of an object by position.
struct Bytes<'r, S> {
    reader: &'r mut PublicContent<S>,
    record: &'r ObjectRecord,
    seg: Segmentation,
}

impl<S: PublicObjects> ObjectAt for Bytes<'_, S> {
    fn object_len(&self) -> u64 {
        self.record.object_len
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> Result<(), String> {
        let mut done = 0usize;
        while done < buf.len() {
            let at = pos.checked_add(done as u64).ok_or("position")?;
            if at >= self.record.object_len {
                return Err("a position past the object".into());
            }
            let index = at / self.seg.segment_bytes();
            let bytes = self.reader.segment(self.record, index)?;
            let from = usize::try_from(at % self.seg.segment_bytes()).map_err(|e| e.to_string())?;
            let left = bytes.get(from..).filter(|b| !b.is_empty());
            let left = left.ok_or("a short segment")?;
            let take = left.len().min(buf.len() - done);
            for (d, s) in buf.iter_mut().skip(done).zip(left) {
                *d = *s;
            }
            done += take;
        }
        Ok(())
    }
}

/// [`ObjectAt`] as a stream of the payload.
struct PayloadReader<'a, O> {
    object: &'a mut O,
    pos: u64,
    end: u64,
}

impl<O: ObjectAt> Read for PayloadReader<'_, O> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.end - self.pos).unwrap_or(usize::MAX);
        let n = left.min(buf.len());
        let part = buf.get_mut(..n).unwrap_or_default();
        self.object
            .read_at(self.pos, part)
            .map_err(io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// A derivative's base, read by range through the same reader.
struct BaseOf<'r, S> {
    reader: &'r mut PublicContent<S>,
    key: ObjectKey,
    len: u64,
    depth: u8,
}

impl<S: PublicObjects> bud_codec::BaseAt for BaseOf<'_, S> {
    fn base_len(&self) -> u64 {
        self.len
    }

    fn read_base_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), CodecError> {
        self.reader
            .fill(&self.key, offset, 0, buf, self.depth)
            .map_err(CodecError::Malformed)
    }
}

fn keep<V: Clone>(
    kept: &mut VecDeque<(BlockKey, V)>,
    most: usize,
    key: BlockKey,
    make: impl FnOnce() -> Result<V, String>,
) -> Result<V, String> {
    if let Some(at) = kept.iter().position(|(k, _)| *k == key) {
        let entry = kept.remove(at).ok_or("cache")?;
        let value = entry.1.clone();
        kept.push_back(entry);
        return Ok(value);
    }
    let value = make()?;
    while kept.len() >= most {
        kept.pop_front();
    }
    kept.push_back((key, value.clone()));
    Ok(value)
}

impl<S: PublicObjects> PublicContent<S> {
    /// A reader over `source`.
    pub const fn new(source: S) -> Self {
        Self {
            source,
            objects: BTreeMap::new(),
            heads: BTreeMap::new(),
            segments: VecDeque::new(),
            blocks: VecDeque::new(),
        }
    }

    /// The content id of the public object at `key`.
    ///
    /// # Errors
    ///
    /// The object is not live, is sealed or is malformed.
    pub fn content_id(&mut self, key: &ObjectKey) -> Result<ContentId, String> {
        Ok(self.open(key)?.record.content_id)
    }

    /// Whether content bytes `start..end` of `key` are read here: a QR video
    /// answers what stands in it as it is, and its player the rest.
    ///
    /// # Errors
    ///
    /// The reason this range is not read, or an object that cannot be had.
    pub fn answers(&mut self, key: &ObjectKey, (start, end): (u64, u64)) -> Result<(), String> {
        self.answers_at(key, start, end, MAX_DEPTH)
    }

    fn answers_at(
        &mut self,
        key: &ObjectKey,
        start: u64,
        end: u64,
        depth: u8,
    ) -> Result<(), String> {
        let depth = depth.checked_sub(1).ok_or("maps over maps over maps")?;
        let o = self.open(key)?;
        match &o.coding {
            Coding::Film(straight) => {
                let mut at = start;
                for s in straight {
                    if s.content <= at {
                        at = at.max(s.content + s.len);
                    }
                }
                if at < end {
                    return Err(PLAYED.into());
                }
            }
            Coding::Map { stretches, bases } => {
                for (i, (from, stretch)) in stretches.iter().enumerate() {
                    let to = stretches
                        .get(i + 1)
                        .map_or(o.header.content_len, |(next, _)| *next);
                    let (a, b) = (start.max(*from), end.min(to));
                    if let (true, Stretch::Copy { base, offset, .. }) = (a < b, stretch) {
                        let (key, _) = bases.get(*base).ok_or("map base")?;
                        let at = offset.checked_add(a - from).ok_or("map copy")?;
                        self.answers_at(key, at, at.saturating_add(b - a), depth)?;
                    }
                }
            }
            Coding::Raw | Coding::Blocks(_) | Coding::Whole(_) => {}
        }
        Ok(())
    }

    /// Fill `buf` with the content of `key` from `offset`.
    ///
    /// # Errors
    ///
    /// A range past the content, or bytes that cannot be had and verified.
    pub fn read(&mut self, key: &ObjectKey, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.fill(key, offset, 0, buf, MAX_DEPTH)
    }

    /// Write content bytes `start..end` of `key` to `out`. For the whole
    /// content the digest is checked too, and the last piece is not written
    /// when it is wrong.
    ///
    /// # Errors
    ///
    /// As [`Self::read`], the output's error, or a digest that does not
    /// match.
    pub fn copy_to(
        &mut self,
        key: &ObjectKey,
        (start, end): (u64, u64),
        out: &mut dyn Write,
    ) -> Result<(), String> {
        let id = self.content_id(key)?;
        let mut check = (start == 0 && end == id.len).then(PublicHasher::new);
        let mut buf = vec![0u8; COPY_BYTES];
        let mut at = start;
        while at < end {
            let n =
                usize::try_from((end - at).min(COPY_BYTES as u64)).map_err(|e| e.to_string())?;
            let piece = buf.get_mut(..n).ok_or("piece")?;
            self.read(key, at, piece)?;
            at += n as u64;
            if let Some(hasher) = check.as_mut() {
                hasher.update(piece);
            }
            if at >= end {
                if let Some(hasher) = check.take() {
                    if hasher.finish() != id {
                        return Err("the content is not the one the record names".into());
                    }
                }
            }
            out.write_all(piece).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn segment(&mut self, record: &ObjectRecord, index: u64) -> Result<Arc<Vec<u8>>, String> {
        let source = &mut self.source;
        keep(
            &mut self.segments,
            KEPT_SEGMENTS,
            (record.commitment, index),
            || source.segment(record, index).map(Arc::new),
        )
    }

    fn open(&mut self, key: &ObjectKey) -> Result<Arc<Opened>, String> {
        if let Some(opened) = self.objects.get(key) {
            return Ok(Arc::clone(opened));
        }
        let (record, bases) = self.source.record(key)?;
        if record.commitment != *key {
            return Err("the record names another object".into());
        }
        if record.content_id.kind != ContentIdKind::Public {
            return Err("the object is sealed".into());
        }
        let seg = Segmentation::new(record.object_len, &record.profile).ok_or("segmentation")?;
        let mut head = vec![0u8; usize::try_from(record.object_len.min(512)).unwrap_or(512)];
        let mut object = Bytes {
            reader: self,
            record: &record,
            seg,
        };
        object.read_at(0, &mut head)?;
        let (header, used) = Header::decode_prefix(&head).map_err(|e| format!("{e:?}"))?;
        let payload = used as u64;
        if header.is_sealed()
            || header.content_digest != record.content_id.digest
            || header.content_len != record.content_id.len
            || payload.checked_add(header.payload_len) != Some(record.object_len)
        {
            return Err("the object's header does not fit its record".into());
        }
        let coding = match header.codec {
            0 if header.payload_len == header.content_len => Coding::Raw,
            BLOCK_FRAME => {
                let mut frame = [0u8; FRAME_HEAD as usize];
                object.read_at(payload, &mut frame)?;
                let block = u64::from(u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]));
                if block == 0 || block > MAX_BLOCK_BYTES {
                    return Err("block frame: block size".into());
                }
                Coding::Blocks(block)
            }
            REFERENCE_MAP => index_map(&mut object, payload, &header, &bases)?,
            QRV => Coding::Film(film_bytes(&mut object, payload, &header)?),
            codec if header.content_len <= MAX_BLOCK_BYTES => Coding::Whole(codec),
            _ => return Err("the coding is not read by range".into()),
        };
        let opened = Arc::new(Opened {
            record,
            seg,
            header,
            payload,
            bases,
            coding,
        });
        if self.objects.len() >= KEPT_OBJECTS {
            self.objects.clear();
            self.heads.clear();
        }
        self.objects.insert(*key, Arc::clone(&opened));
        Ok(opened)
    }

    fn fill(
        &mut self,
        key: &ObjectKey,
        offset: u64,
        hint: u64,
        buf: &mut [u8],
        depth: u8,
    ) -> Result<(), String> {
        let depth = depth.checked_sub(1).ok_or("maps over maps over maps")?;
        let o = self.open(key)?;
        let len = o.header.content_len;
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > len)
        {
            return Err("a range past the content".into());
        }
        let mut done = 0usize;
        while done < buf.len() {
            let at = offset + done as u64;
            let rest = buf.get_mut(done..).unwrap_or_default();
            done += match &o.coding {
                Coding::Raw => {
                    self.bytes(&o).read_at(o.payload + at, rest)?;
                    rest.len()
                }
                Coding::Blocks(size) => {
                    let index = at / size;
                    let hint = if done == 0 { hint } else { 0 };
                    let block = self.block(&o, *size, index, hint)?;
                    copy_part(&block, at - index * size, rest)?
                }
                Coding::Whole(codec) => {
                    let content = self.whole(&o, *codec, depth)?;
                    copy_part(&content, at, rest)?
                }
                Coding::Film(straight) => {
                    let s = straight
                        .iter()
                        .find(|s| s.content <= at && at - s.content < s.len)
                        .ok_or(PLAYED)?;
                    let n = usize::try_from(s.len - (at - s.content))
                        .unwrap_or(usize::MAX)
                        .min(rest.len());
                    let from = o.payload + s.stored + (at - s.content);
                    self.bytes(&o)
                        .read_at(from, rest.get_mut(..n).ok_or("film")?)?;
                    n
                }
                Coding::Map { stretches, bases } => {
                    let place = stretches.partition_point(|(start, _)| *start <= at);
                    let (start, stretch) = place
                        .checked_sub(1)
                        .and_then(|i| stretches.get(i))
                        .ok_or("map")?;
                    let end = stretches.get(place).map_or(len, |(next, _)| *next);
                    let n = usize::try_from(end - at)
                        .unwrap_or(usize::MAX)
                        .min(rest.len());
                    let part = rest.get_mut(..n).ok_or("map")?;
                    match *stretch {
                        Stretch::Copy { base, offset, hint } => {
                            let (key, digest) = bases.get(base).ok_or("map base")?;
                            if self.open(key)?.record.content_id.digest != *digest {
                                return Err("the base's record names another content".into());
                            }
                            // The hint is of the copy's first block.
                            let hint = if at == *start { hint } else { 0 };
                            let from = offset.checked_add(at - start).ok_or("map copy")?;
                            self.fill(key, from, hint, part, depth)?;
                        }
                        Stretch::Literal {
                            codec,
                            at: pos,
                            coded,
                        } => {
                            let block = self.coded(&o, (pos, coded), end - start, |b, l| {
                                bud_codec::decode(codec, b, l)
                            })?;
                            copy_part(&block, at - start, part)?;
                        }
                    }
                    n
                }
            };
        }
        Ok(())
    }

    fn bytes<'r>(&'r mut self, o: &'r Opened) -> Bytes<'r, S> {
        Bytes {
            reader: self,
            record: &o.record,
            seg: o.seg,
        }
    }

    /// The block of `len` content bytes coded in payload bytes
    /// `at..at + coded`.
    fn coded(
        &mut self,
        o: &Opened,
        (at, coded): (u64, u64),
        len: u64,
        decode: impl FnOnce(&[u8], u64) -> Result<Vec<u8>, CodecError>,
    ) -> Result<Arc<Vec<u8>>, String> {
        let key = (o.record.commitment, at);
        if let Some((_, block)) = self.blocks.iter().find(|(k, _)| *k == key) {
            return Ok(Arc::clone(block));
        }
        if coded > 2 * MAX_BLOCK_BYTES || at.checked_add(coded) > Some(o.header.payload_len) {
            return Err("a block past the payload".into());
        }
        let mut body = vec![0u8; usize::try_from(coded).map_err(|e| e.to_string())?];
        self.bytes(o).read_at(o.payload + at, &mut body)?;
        let block = Arc::new(decode(&body, len).map_err(|e| format!("{e:?}"))?);
        keep(&mut self.blocks, KEPT_BLOCKS, key, || Ok(block))
    }

    fn head(&mut self, o: &Opened, at: u64) -> Result<(u16, u64), String> {
        if at.checked_add(BLOCK_HEAD) > Some(o.header.payload_len) {
            return Err("a block past the payload".into());
        }
        let mut head = [0u8; BLOCK_HEAD as usize];
        self.bytes(o).read_at(o.payload + at, &mut head)?;
        Ok((
            u16::from_le_bytes([head[0], head[1]]),
            u64::from(u32::from_le_bytes([head[2], head[3], head[4], head[5]])),
        ))
    }

    /// Block `index` of a block frame. Its head is where the hint says, or
    /// where it would be if every block before it were stored as it is and
    /// it reads as one stored so itself; otherwise the heads are walked.
    fn block(
        &mut self,
        o: &Opened,
        size: u64,
        index: u64,
        hint: u64,
    ) -> Result<Arc<Vec<u8>>, String> {
        let content = o.header.content_len;
        let len = size.min(content - index * size);
        let known = self
            .heads
            .get(&o.record.commitment)
            .and_then(|h| h.get(usize::try_from(index).ok()?).copied());
        let at = if let Some(at) = known {
            at
        } else if let Some(at) = hint.checked_sub(1) {
            at
        } else {
            let straight = index
                .checked_mul(size + BLOCK_HEAD)
                .and_then(|n| n.checked_add(FRAME_HEAD))
                .ok_or("block frame")?;
            // The last block's end closes the payload as well, so the guess
            // is not made for a frame of another length.
            let blocks = content.div_ceil(size);
            let stored = blocks
                .checked_mul(BLOCK_HEAD)
                .and_then(|n| n.checked_add(FRAME_HEAD + content))
                == Some(o.header.payload_len);
            if stored && self.head(o, straight)? == (0, len) {
                straight
            } else {
                self.walk_heads(o, index)?
            }
        };
        let (codec, coded) = self.head(o, at)?;
        self.coded(o, (at + BLOCK_HEAD, coded), len, |b, l| {
            bud_codec::decode_frame_block(codec, b, l)
        })
    }

    fn walk_heads(&mut self, o: &Opened, index: u64) -> Result<u64, String> {
        let key = o.record.commitment;
        let want = usize::try_from(index).map_err(|e| e.to_string())?;
        let mut found = self.heads.remove(&key).unwrap_or_default();
        if found.is_empty() {
            found.push(FRAME_HEAD);
        }
        while found.len() <= want {
            let last = found.last().copied().ok_or("block frame")?;
            let (_, coded) = self.head(o, last)?;
            found.push(last + BLOCK_HEAD + coded);
        }
        let at = found.get(want).copied().ok_or("block frame")?;
        self.heads.insert(key, found);
        Ok(at)
    }

    /// The whole content of an object of at most one block.
    fn whole(&mut self, o: &Opened, codec: u16, depth: u8) -> Result<Arc<Vec<u8>>, String> {
        let len = o.header.payload_len;
        let base = o.record.reference.base.or_else(|| o.bases.first().copied());
        let Some(base) = base else {
            return self.coded(o, (0, len), o.header.content_len, |b, l| {
                bud_codec::decode(codec, b, l)
            });
        };
        let key = (o.record.commitment, 0);
        if let Some((_, block)) = self.blocks.iter().find(|(k, _)| *k == key) {
            return Ok(Arc::clone(block));
        }
        let id = self.content_id(&base)?;
        let len = usize::try_from(o.record.object_len)
            .ok()
            .filter(|n| *n as u64 <= 2 * MAX_BLOCK_BYTES)
            .ok_or("a derivative longer than a block")?;
        let mut object = vec![0u8; len];
        self.bytes(o).read_at(0, &mut object)?;
        let mut at = BaseOf {
            reader: self,
            key: base,
            len: id.len,
            depth,
        };
        // A derivative is one block, so its own content digest settles it.
        let content =
            super::pipeline::view_derived_object_at(&o.record, &object, &mut at, id.digest)
                .map_err(|e| format!("{e:?}"))?;
        let content = Arc::new(content);
        keep(&mut self.blocks, KEPT_BLOCKS, key, || Ok(content))
    }
}

/// Why a range of a QR video is refused here: the machine wrote it, and only
/// a reader that has one plays it.
pub const PLAYED: &str = "a QR video is played by its reader, from its symbols";

/// The most bytes of a video's cover read here; the cover of a longer one
/// is its player's.
const LONGEST_COVER: u64 = 64 << 10;

/// The straight bytes of the video in `object`'s payload.
fn film_bytes<O: ObjectAt>(
    object: &mut O,
    payload: u64,
    header: &Header,
) -> Result<Vec<Straight>, String> {
    for most in [512, LONGEST_COVER] {
        let len = header.payload_len.min(most);
        let mut head = vec![0u8; usize::try_from(len).map_err(|e| e.to_string())?];
        object.read_at(payload, &mut head)?;
        let Some(straight) = straight_bytes(&head) else {
            continue;
        };
        if straight.iter().any(|s| {
            s.content.saturating_add(s.len) > header.content_len
                || s.stored.saturating_add(s.len) > header.payload_len
        }) {
            return Err("the video is shorter than its cover says".into());
        }
        return Ok(straight);
    }
    Err(PLAYED.into())
}

fn copy_part(from: &[u8], at: u64, to: &mut [u8]) -> Result<usize, String> {
    let at = usize::try_from(at).map_err(|e| e.to_string())?;
    let from = from
        .get(at..)
        .filter(|b| !b.is_empty() || to.is_empty())
        .ok_or("a short block")?;
    let n = from.len().min(to.len());
    for (d, s) in to.iter_mut().zip(from) {
        *d = *s;
    }
    Ok(n)
}

/// Read a map's entries once: where each stretch of its content is.
fn index_map<O: ObjectAt>(
    object: &mut O,
    payload: u64,
    header: &Header,
    bases: &[ObjectKey],
) -> Result<Coding, String> {
    let mut stretches = Vec::new();
    let mut at = 0u64;
    let mut wrong = false;
    let reader = io::BufReader::with_capacity(
        1 << 16,
        PayloadReader {
            object,
            pos: payload,
            end: payload + header.payload_len,
        },
    );
    let digests = bud_codec::walk_map(reader, |entry| {
        let (len, stretch) = match *entry {
            MapEntry::Copy {
                base_index,
                offset,
                len,
                hint,
            } => (
                len,
                Stretch::Copy {
                    base: usize::try_from(base_index).unwrap_or(usize::MAX),
                    offset,
                    hint,
                },
            ),
            MapEntry::Literal {
                len,
                codec,
                at,
                coded_len,
            } => (
                len,
                Stretch::Literal {
                    codec,
                    at,
                    coded: coded_len,
                },
            ),
        };
        if stretches.len() >= MAX_ENTRIES {
            wrong = true;
            return;
        }
        stretches.push((at, stretch));
        match at.checked_add(len) {
            Some(end) => at = end,
            None => wrong = true,
        }
    })
    .map_err(|e| format!("{e:?}"))?;
    if wrong || at != header.content_len || digests.len() != bases.len() {
        return Err("the map does not fit its record".into());
    }
    Ok(Coding::Map {
        stretches,
        bases: bases.iter().copied().zip(digests).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bof1::Object;
    use crate::limits::Profile;
    use crate::segment::commit_object;

    /// Objects as bytes; every segment read is counted.
    #[derive(Default)]
    struct Shelf {
        objects: BTreeMap<ObjectKey, (ObjectRecord, Vec<u8>, Vec<ObjectKey>)>,
        read: Vec<(ObjectKey, u64)>,
    }

    impl PublicObjects for &mut Shelf {
        fn record(&mut self, key: &ObjectKey) -> Result<(ObjectRecord, Vec<ObjectKey>), String> {
            let (record, _, bases) = self.objects.get(key).ok_or("unknown")?;
            Ok((record.clone(), bases.clone()))
        }

        fn segment(&mut self, record: &ObjectRecord, index: u64) -> Result<Vec<u8>, String> {
            self.read.push((record.commitment, index));
            let (_, bytes, _) = self.objects.get(&record.commitment).ok_or("unknown")?;
            let size = usize::try_from(record.profile.segment_bytes()).unwrap();
            let chunk = bytes.chunks(size).nth(usize::try_from(index).unwrap());
            chunk.map(<[u8]>::to_vec).ok_or_else(|| "no segment".into())
        }
    }

    impl Shelf {
        fn put(&mut self, object: &Object, id: ContentId, bases: &[ObjectKey]) -> ObjectKey {
            let bytes = object.encode().unwrap();
            let commitment = commit_object(&bytes, &Profile::P0).unwrap();
            let record = ObjectRecord {
                content_id: id,
                object_len: bytes.len() as u64,
                commitment,
                profile: Profile::P0,
                codec: object.header.codec,
                symbols_per_segment: 0,
                segments_root: [0; 32],
                reference: crate::reference::ReferenceFields::default(),
                class: crate::placement::Durability::default(),
                placement_rule: 2,
                tail_symbols: 0,
            };
            self.objects
                .insert(commitment, (record, bytes, bases.to_vec()));
            commitment
        }

        fn raw(&mut self, content: &[u8]) -> ObjectKey {
            self.put(
                &Object::raw_public(content),
                ContentId::public(content),
                &[],
            )
        }
    }

    fn noise(len: usize, seed: u32) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[1]
            })
            .collect()
    }

    #[test]
    fn a_seek_reads_only_the_segments_it_needs() {
        let size = usize::try_from(Profile::P0.segment_bytes()).unwrap();
        let content = noise(3 * size, 1);
        let mut shelf = Shelf::default();
        let key = shelf.raw(&content);
        let mut buf = vec![0u8; 2_000];
        PublicContent::new(&mut shelf)
            .read(&key, 2 * size as u64 + 5_000, &mut buf)
            .unwrap();
        assert_eq!(buf, content[2 * size + 5_000..2 * size + 7_000]);
        // The header's segment and the one that holds the range.
        assert_eq!(shelf.read, [(key, 0), (key, 2)]);
        // Across a boundary, both sides and nothing else.
        shelf.read.clear();
        PublicContent::new(&mut shelf)
            .read(&key, 2 * size as u64 - 1_000, &mut buf)
            .unwrap();
        assert_eq!(buf, content[2 * size - 1_000..2 * size + 1_000]);
        assert_eq!(shelf.read, [(key, 0), (key, 1), (key, 2)]);
    }

    /// `content` as a QR video that goes straight after `lane` scenes the
    /// machine wrote in `stored` bytes; without them, all of it straight.
    fn film(content: &[u8], lane: Option<(usize, usize)>) -> Object {
        let mut payload = crate::film::MAGIC.to_vec();
        let differs = lane.is_some();
        payload.push(u8::from(differs) << 1);
        let varint = |out: &mut Vec<u8>, mut v: usize| {
            while v > 127 {
                out.push(u8::try_from(v & 127).unwrap() | 128);
                v >>= 7;
            }
            out.push(u8::try_from(v).unwrap());
        };
        varint(&mut payload, content.len());
        payload.extend(
            &crate::film::film_name(content)[..if content.len() <= 64 << 10 { 4 } else { 8 }],
        );
        let mut from = 0;
        if let Some((scenes, stored)) = lane {
            // One lane of text; its scenes, then the rest straight.
            payload.extend([1, 0, 2]);
            varint(&mut payload, scenes << 1);
            varint(&mut payload, stored);
            varint(&mut payload, 1);
            payload.extend(std::iter::repeat_n(0xAA, stored));
            from = scenes * 2_911;
        }
        payload.extend(&content[from..]);
        let mut object = Object::raw_public(content);
        object.header.codec = QRV;
        object.header.payload_len = payload.len() as u64;
        object.payload = payload;
        object
    }

    #[test]
    fn a_seek_in_a_straight_film_reads_only_its_symbols() {
        let size = usize::try_from(Profile::P0.segment_bytes()).unwrap();
        let content = noise(3 * size, 5);
        let id = ContentId::public(&content);
        let mut shelf = Shelf::default();
        let song = shelf.put(&film(&content, None), id, &[]);
        let mut buf = vec![0u8; 2_000];
        let mut reader = PublicContent::new(&mut shelf);
        reader
            .answers(&song, (0, content.len() as u64))
            .expect("the whole is straight");
        reader
            .read(&song, 2 * size as u64 + 5_000, &mut buf)
            .unwrap();
        assert_eq!(buf, content[2 * size + 5_000..2 * size + 7_000]);
        assert_eq!(shelf.read, [(song, 0), (song, 2)]);
        // Whole, to the content id of the record.
        let mut whole = Vec::new();
        PublicContent::new(&mut shelf)
            .copy_to(&song, (0, content.len() as u64), &mut whole)
            .unwrap();
        assert_eq!(whole, content);

        // The scenes a machine wrote are its player's; those behind them
        // are read as they stand.
        let mixed = shelf.put(&film(&content, Some((10, 700))), id, &[]);
        let end = content.len() as u64;
        let mut reader = PublicContent::new(&mut shelf);
        assert_eq!(reader.answers(&mixed, (0, end)), Err(PLAYED.to_owned()));
        assert_eq!(
            reader.answers(&mixed, (29_109, end)),
            Err(PLAYED.to_owned())
        );
        reader.answers(&mixed, (29_110, end)).unwrap();
        assert!(reader.read(&mixed, 29_000, &mut buf).is_err());
        reader.read(&mixed, 29_110, &mut buf).unwrap();
        assert_eq!(buf, content[29_110..31_110]);

        // A cover that says more than the object holds is refused.
        let mut short = film(&content[..20_000], None);
        short.payload.truncate(9_000);
        short.header.payload_len = 9_000;
        let short = shelf.put(&short, ContentId::public(&content[..20_000]), &[]);
        assert!(PublicContent::new(&mut shelf).content_id(&short).is_err());
    }

    /// `content` as a block frame, each block stored as it is, or
    /// with what the codec register picks for it.
    fn framed(content: &[u8], block: usize, coded: bool) -> Vec<u8> {
        let mut out = vec![BLOCK_FRAME as u8, 1];
        out.extend_from_slice(&u32::try_from(block).unwrap().to_le_bytes());
        for piece in content.chunks(block) {
            let (codec, body) = if coded {
                let s = bud_codec::select(piece);
                (s.codec, s.payload)
            } else {
                (0, piece.to_vec())
            };
            out.extend_from_slice(&codec.to_le_bytes());
            out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&body);
        }
        out
    }

    #[test]
    fn a_range_of_a_block_frame_is_read_whatever_its_blocks_are() {
        let mut content = noise(10_000, 2);
        content.extend(b"the same words again and again. ".repeat(400));
        content.extend(noise(3_333, 3));
        for coded in [false, true] {
            let payload = framed(&content, 4_096, coded);
            let object = Object::public_coded(BLOCK_FRAME, payload, &content).unwrap();
            let mut shelf = Shelf::default();
            let key = shelf.put(&object, ContentId::public(&content), &[]);
            let mut reader = PublicContent::new(&mut shelf);
            for (from, len) in [
                (0usize, 1usize),
                (4_095, 2),
                (9_000, 9_000),
                (content.len() - 5, 5),
                (0, content.len()),
            ] {
                let mut buf = vec![0u8; len];
                reader.read(&key, from as u64, &mut buf).unwrap();
                assert_eq!(buf, content[from..from + len], "{from}+{len} coded {coded}");
            }
            let mut past = [0u8; 6];
            assert!(reader
                .read(&key, content.len() as u64 - 5, &mut past)
                .is_err());
        }
    }

    #[test]
    fn a_range_of_a_map_is_read_from_its_bases_and_its_literals() {
        let (a, b) = (noise(20_000, 4), noise(9_000, 5));
        let own = b"bytes of the map's own".to_vec();
        let mut shelf = Shelf::default();
        let ka = shelf.raw(&a);
        let kb = shelf.raw(&b);
        let mut w = bud_codec::MapWriter::new(&[
            ContentId::public(&a).digest,
            ContentId::public(&b).digest,
        ])
        .unwrap();
        w.copy(0, 5_000, 10_000, 0).unwrap();
        w.literal(&own).unwrap();
        w.copy(1, 0, 9_000, 0).unwrap();
        let content = [&a[5_000..15_000], &own[..], &b[..]].concat();
        let id = ContentId::public(&content);
        let object = Object::public_map(w.finish().unwrap().0, id).unwrap();
        let map = shelf.put(&object, id, &[ka, kb]);
        let mut out = Vec::new();
        PublicContent::new(&mut shelf)
            .copy_to(&map, (0, id.len), &mut out)
            .unwrap();
        assert_eq!(out, content);
        shelf.read.clear();
        let mut buf = vec![0u8; 30];
        PublicContent::new(&mut shelf)
            .read(&map, 9_990, &mut buf)
            .unwrap();
        assert_eq!(buf, content[9_990..10_020]);
        assert!(shelf.read.iter().all(|(k, _)| *k != kb), "b is not touched");
        // Bases in another order than the map names them are refused.
        shelf.objects.get_mut(&map).unwrap().2 = vec![kb, ka];
        assert!(PublicContent::new(&mut shelf)
            .read(&map, 0, &mut buf)
            .is_err());
        // Bytes that are not the content the record names are not handed
        // over whole.
        shelf.objects.get_mut(&map).unwrap().2 = vec![ka, kb];
        let stored = &mut shelf.objects.get_mut(&kb).unwrap().1;
        *stored.last_mut().unwrap() ^= 1;
        let mut out = Vec::new();
        assert!(PublicContent::new(&mut shelf)
            .copy_to(&map, (0, id.len), &mut out)
            .is_err());
        assert!(out.len() < content.len());
    }
}
