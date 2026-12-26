//! The outside of a QR video (codec 29): its cover and its name.
//!
//! `bud-qrv` writes and plays the videos. What is here is all that a holder,
//! a gateway or a validator ever needs of one: how long its content is and
//! which contents it leans on. Nothing here plays a scene, so no node links
//! the machine.
//!
//! A content is named by the first eight bytes of its video's root. A public
//! record carries its own name, a video's cover the names of its sources, and
//! the two are held together: whoever takes the first symbol of a video
//! refuses it when the names its cover gives are not those of the objects its
//! record leans on.

use super::bof1::Header;
use super::content_id::ContentIdKind;
use super::custody::{symbol_leaf, verify_segment_root, verify_symbol_root_path, PathStep};
use super::pipeline::{ObjectRecord, PreparedUpload};
use super::reference::ReferenceFields;
use super::segment::Segmentation;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The first bytes of a QR video.
pub const MAGIC: [u8; 4] = *b"BQV3";
/// Bytes one scene carries.
const SCENE_BYTES: usize = 2_911;
/// The longest content one video carries.
pub const MAX_FILM_CONTENT: u64 = 1 << 30;
/// The most sources one video names.
pub const MAX_SOURCES: usize = 16;
/// The most lanes one video has.
const MAX_LANES: u64 = 4_096;
/// A content of up to so many bytes is held to four bytes of its root, a
/// longer one to eight.
const SMALL: u64 = 64 << 10;

/// What a content is called: the first eight bytes of its video's root.
pub type FilmName = [u8; 8];

/// What the cover of a QR video says before its scenes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cover {
    /// Bytes of the content.
    pub len: u64,
    /// The first four or eight bytes of the content's video root.
    pub check: Vec<u8>,
    /// The sources, in the order the scenes count them.
    pub sources: Vec<FilmName>,
}

/// Why a video does not fit its record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FilmError {
    /// The bytes do not start with a cover.
    #[error("not the cover of a QR video")]
    Cover,
    /// The cover gives another length or name than the record.
    #[error("the cover is of another content than the record")]
    Content,
    /// The cover's sources are not the objects the record leans on.
    #[error("the cover names other sources than the record")]
    Sources,
    /// The symbol shown is not the object's first one.
    #[error("the first symbol does not stand under the record's root")]
    Unproven,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    /// Seven bits a byte, the lowest first, never longer than it must be.
    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..10u32 {
            let b = self.byte()?;
            if i == 9 && b > 1 {
                return None;
            }
            v |= u64::from(b & 127) << (7 * i);
            if b < 128 {
                return (b != 0 || i == 0).then_some(v);
            }
        }
        None
    }

    /// Step over one plane of the machine.
    fn plane(&mut self) -> Option<()> {
        match self.byte()? & 15 {
            0 | 4 => {}
            1 => {
                self.byte()?;
            }
            2 | 5 => {
                self.varint()?;
                self.varint()?;
            }
            3 => {
                let row = self.varint()?;
                self.byte()?;
                self.varint()?;
                if row > 0 {
                    self.varint()?;
                }
            }
            _ => return None,
        }
        Some(())
    }
}

impl Cover {
    /// Read the cover from the first bytes of a video. `head` may end
    /// anywhere after the sources.
    ///
    /// # Errors
    ///
    /// [`FilmError::Cover`] for bytes no video starts with.
    pub fn read(head: &[u8]) -> Result<Self, FilmError> {
        Self::parse(head).ok_or(FilmError::Cover)
    }

    fn parse(head: &[u8]) -> Option<Self> {
        let mut r = Reader(head);
        Self::take(&mut r).map(|(cover, ..)| cover)
    }

    /// The cover's part every reader shares, with its flags and how many
    /// bytes its scenes show.
    fn take(r: &mut Reader<'_>) -> Option<(Self, u8, u64)> {
        if r.take(4)? != MAGIC {
            return None;
        }
        let kind = r.byte()?;
        let flag = |k: u8| kind >> k & 1 == 1;
        if flag(7) || flag(6) && !flag(1) {
            return None;
        }
        let shown = r.varint()?;
        let len = if flag(0) { r.varint()? } else { shown };
        if len.max(shown) > MAX_FILM_CONTENT {
            return None;
        }
        let check = r.take(if len <= SMALL { 4 } else { 8 })?.to_vec();
        let count = match (flag(2), flag(5)) {
            (true, true) => 1,
            (true, false) => usize::try_from(r.varint()?)
                .ok()
                .filter(|n| (2..=MAX_SOURCES).contains(n))?,
            (false, true) => return None,
            (false, false) => 0,
        };
        let mut sources = Vec::with_capacity(count);
        for _ in 0..count {
            sources.push(FilmName::try_from(r.take(8)?).ok()?);
        }
        let cover = Self {
            len,
            check,
            sources,
        };
        Some((cover, kind, shown))
    }

    /// Hold the cover to a record: the content's length and name, and the
    /// names of the objects it leans on in any order.
    ///
    /// # Errors
    ///
    /// [`FilmError::Content`] and [`FilmError::Sources`].
    pub fn fits(&self, len: u64, name: &FilmName, sources: &[FilmName]) -> Result<(), FilmError> {
        if self.len != len || !name.starts_with(&self.check) {
            return Err(FilmError::Content);
        }
        let (mut said, mut held) = (self.sources.clone(), sources.to_vec());
        said.sort_unstable();
        held.sort_unstable();
        if said == held {
            Ok(())
        } else {
            Err(FilmError::Sources)
        }
    }
}

/// Bytes of a content that stand in its video as they are: a player reads
/// them out of the symbols, and no machine runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Straight {
    /// Where they start in the content.
    pub content: u64,
    /// Where they start in the video.
    pub stored: u64,
    /// How many there are.
    pub len: u64,
}

/// The straight bytes of the video that starts with `head`, in order: all of
/// a song or an AV1 film, and none of a content that was opened or laid over
/// another. `None` where `head` ends inside the cover or is none.
#[must_use]
pub fn straight_bytes(head: &[u8]) -> Option<Vec<Straight>> {
    const OPENED: u8 = 1;
    const DIFFERS: u8 = 1 << 1;
    const LAID: u8 = 1 << 4;
    const USUAL: u8 = 1 << 6;
    let mut r = Reader(head);
    let (_, kind, shown) = Cover::take(&mut r)?;
    if kind & (OPENED | LAID | USUAL) != 0 {
        return Some(Vec::new());
    }
    let whole = |r: &Reader<'_>| (head.len() - r.0.len()) as u64;
    if kind & DIFFERS == 0 {
        return Some(vec![Straight {
            content: 0,
            stored: whole(&r),
            len: shown,
        }]);
    }
    let lanes = r.varint().filter(|n| (1..=MAX_LANES).contains(n))?;
    for _ in 0..lanes {
        r.plane()?;
    }
    let count = r.varint()?;
    if count == 0 || count > shown.div_ceil(SCENE_BYTES as u64) {
        return None;
    }
    let (mut at, mut stored) = (0u64, 0u64);
    let mut out: Vec<Straight> = Vec::new();
    for k in 1..=count {
        let last = k == count;
        let v = r.varint()?;
        let len = match (last, v >> 1) {
            (true, 0) => shown.checked_sub(at)?,
            (false, n) => n.checked_mul(SCENE_BYTES as u64)?,
            _ => return None,
        };
        let end = at.checked_add(len).filter(|e| len > 0 && *e <= shown)?;
        if v & 1 == 1 {
            match out.last_mut() {
                Some(s) if s.content + s.len == at && s.stored + s.len == stored => s.len += len,
                _ => out.push(Straight {
                    content: at,
                    stored,
                    len,
                }),
            }
            stored = stored.checked_add(len)?;
        } else {
            if lanes > 1 {
                r.varint().filter(|l| *l < lanes)?;
            }
            if !last {
                stored = stored.checked_add(r.varint()?)?;
            }
        }
        at = end;
    }
    let cover = whole(&r);
    for s in &mut out {
        s.stored = s.stored.checked_add(cover)?;
    }
    Some(out)
}

/// The first symbol of a public QR video with its paths to the record: the
/// one piece of the object that says what it leans on. A registration
/// carries it, so the chain itself refuses a record whose sources are not
/// the cover's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilmHead {
    /// The first symbol of the first segment.
    pub symbol: Vec<u8>,
    /// From the symbol to its segment's root.
    pub symbol_path: Vec<PathStep>,
    /// The first segment's root.
    pub segment_root: [u8; 32],
    /// From that root to the record's.
    pub segment_path: Vec<PathStep>,
}

/// The longest path of either tree: 2^14 symbols, 2^21 segments.
const MAX_PATH: usize = 24;

impl FilmHead {
    /// The head of a segment coded over `leaves`, whose first symbol is
    /// `symbol`, under `roots`.
    #[must_use]
    pub fn of(symbol: &[u8], leaves: &[(u32, [u8; 32])], roots: &[[u8; 32]]) -> Option<Self> {
        Some(Self {
            symbol: symbol.to_vec(),
            symbol_path: super::custody::prove_symbol_root_path(leaves, 0)?,
            segment_root: *roots.first()?,
            segment_path: super::custody::prove_segment_root(roots, 0)?,
        })
    }

    /// The head of an upload held in memory.
    #[must_use]
    pub fn of_upload(up: &PreparedUpload) -> Option<Self> {
        let symbols = up.segments.first()?;
        let leaves = super::custody::symbol_leaves(symbols);
        Self::of(&symbols.first()?.data, &leaves, &up.segment_roots)
    }

    /// The cover of the video `record` registers, once the symbol is proven
    /// to be the object's first and its header to be the record's.
    ///
    /// # Errors
    ///
    /// [`FilmError::Unproven`], [`FilmError::Content`] and
    /// [`FilmError::Cover`].
    pub fn cover(&self, record: &ObjectRecord) -> Result<Cover, FilmError> {
        let seg =
            Segmentation::new(record.object_len, &record.profile).ok_or(FilmError::Unproven)?;
        if self.symbol.len() != usize::from(record.profile.symbol_size)
            || self.symbol_path.len() > MAX_PATH
            || self.segment_path.len() > MAX_PATH
            || !verify_symbol_root_path(
                self.segment_root,
                u64::from(record.space_of(0)),
                0,
                0,
                symbol_leaf(&self.symbol),
                &self.symbol_path,
            )
            || !verify_segment_root(
                &record.segments_root,
                seg.count(),
                0,
                &self.segment_root,
                &self.segment_path,
            )
        {
            return Err(FilmError::Unproven);
        }
        cover_in(record, &self.symbol)
    }
}

/// The cover of the public video whose object starts with `first`: its
/// header held to `record`.
///
/// # Errors
///
/// [`FilmError::Content`] for a header of another content or codec, and
/// [`FilmError::Cover`].
pub fn cover_in(record: &ObjectRecord, first: &[u8]) -> Result<Cover, FilmError> {
    let (header, used) = Header::decode_prefix(first).map_err(|_| FilmError::Content)?;
    let id = &record.content_id;
    if id.kind != ContentIdKind::Public
        || header.is_sealed()
        || header.codec != bud_codec::QRV
        || record.codec != bud_codec::QRV
        || header.content_digest != id.digest
        || header.content_len != id.len
        || (used as u64).checked_add(header.payload_len) != Some(record.object_len)
    {
        return Err(FilmError::Content);
    }
    let payload = usize::try_from(header.payload_len).unwrap_or(usize::MAX);
    let rest = first.get(used..).ok_or(FilmError::Cover)?;
    Cover::read(rest.get(..rest.len().min(payload)).unwrap_or_default())
}

/// Domain of the salt a sealed video is sealed under.
const FILM_SALT_TAG: &[u8] = b"bud/film-salt/v1";

/// The salt a video of SHA-256 `film` is sealed under in place of `salt`,
/// which seals the content itself: one salt never seals two plaintexts, and
/// another machine may write the same content as another video.
#[must_use]
pub fn film_salt(salt: &[u8; 32], film: &[u8; 32]) -> [u8; 32] {
    super::hash::hash_fields_bytes(&[FILM_SALT_TAG, salt, film])
}

/// [`film_salt`] of a video held in memory.
#[must_use]
pub fn film_salt_of(salt: &[u8; 32], film: &[u8]) -> [u8; 32] {
    film_salt(salt, &Sha256::digest(film).into())
}

/// Hold a video to the records of the objects it leans on.
///
/// # Errors
///
/// [`FilmError::Sources`] when one has no name or the names are not the
/// cover's, and [`FilmError::Content`].
pub fn check_sources<'r>(
    record: &ObjectRecord,
    cover: &Cover,
    sources: impl IntoIterator<Item = &'r ReferenceFields>,
) -> Result<(), FilmError> {
    let names = sources
        .into_iter()
        .map(|r| r.name)
        .collect::<Option<Vec<_>>>()
        .ok_or(FilmError::Sources)?;
    let own = record.reference.name.ok_or(FilmError::Content)?;
    cover.fits(record.content_id.len, &own, &names)
}

/// The root of a content's QR video, folded as the bytes pass: the same root
/// `bud-qrv` gives the whole content.
#[derive(Clone)]
pub struct VideoHasher {
    scene: Sha256,
    in_scene: usize,
    scenes: u64,
    len: u64,
    /// One finished subtree a level, the lowest first.
    row: Vec<Option<[u8; 32]>>,
}

impl Default for VideoHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl VideoHasher {
    /// A hasher at the start of a content.
    #[must_use]
    pub fn new() -> Self {
        Self {
            scene: scene_hasher(0),
            in_scene: 0,
            scenes: 0,
            len: 0,
            row: Vec::new(),
        }
    }

    /// Feed the next bytes.
    pub fn update(&mut self, mut bytes: &[u8]) {
        self.len = self.len.saturating_add(bytes.len() as u64);
        while !bytes.is_empty() {
            let n = (SCENE_BYTES - self.in_scene).min(bytes.len());
            let (now, rest) = bytes.split_at(n);
            self.scene.update(now);
            self.in_scene += n;
            bytes = rest;
            if self.in_scene == SCENE_BYTES {
                self.close();
            }
        }
    }

    fn close(&mut self) {
        self.scenes += 1;
        self.in_scene = 0;
        let done = std::mem::replace(&mut self.scene, scene_hasher(self.scenes));
        let mut node: [u8; 32] = done.finalize().into();
        for level in &mut self.row {
            match level.take() {
                Some(left) => node = pair(&left, &node),
                None => {
                    *level = Some(node);
                    return;
                }
            }
        }
        self.row.push(Some(node));
    }

    /// The root.
    #[must_use]
    pub fn finish(mut self) -> [u8; 32] {
        if self.in_scene > 0 {
            self.close();
        }
        let mut top: Option<[u8; 32]> = None;
        for left in self.row.iter().flatten() {
            top = Some(top.map_or(*left, |right| pair(left, &right)));
        }
        let mut h = Sha256::new();
        h.update(b"BDLM_QR_VIDEO_V1");
        h.update(self.len.to_le_bytes());
        h.update(top.unwrap_or([0; 32]));
        h.finalize().into()
    }

    /// The name: the root's first eight bytes.
    #[must_use]
    pub fn name(self) -> FilmName {
        let [a, b, c, d, e, f, g, h, ..] = self.finish();
        [a, b, c, d, e, f, g, h]
    }
}

fn scene_hasher(index: u64) -> Sha256 {
    let mut h = Sha256::new();
    h.update(b"BDLM_QR_SCENE_V1");
    h.update(index.to_le_bytes());
    h
}

fn pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"BDLM_QR_NODE_V1");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The name of `content`.
#[must_use]
pub fn film_name(content: &[u8]) -> FilmName {
    let mut h = VideoHasher::new();
    h.update(content);
    h.name()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule as `bud-qrv` writes it: rows folded by pairs, the odd one
    /// carried up.
    fn by_rows(content: &[u8]) -> [u8; 32] {
        let mut row: Vec<[u8; 32]> = content
            .chunks(SCENE_BYTES)
            .zip(0u64..)
            .map(|(s, i)| {
                let mut h = scene_hasher(i);
                h.update(s);
                h.finalize().into()
            })
            .collect();
        while row.len() > 1 {
            row = row
                .chunks(2)
                .map(|p| {
                    if p.len() == 2 {
                        pair(&p[0], &p[1])
                    } else {
                        p[0]
                    }
                })
                .collect();
        }
        let mut h = Sha256::new();
        h.update(b"BDLM_QR_VIDEO_V1");
        h.update((content.len() as u64).to_le_bytes());
        h.update(row.first().copied().unwrap_or([0; 32]));
        h.finalize().into()
    }

    #[test]
    fn the_root_is_the_same_however_the_content_is_handed_in() {
        for scenes in 0..18usize {
            for tail in [0usize, 1, 2_910] {
                let content: Vec<u8> = (0..scenes * SCENE_BYTES + tail)
                    .map(|i| (i % 251) as u8)
                    .collect();
                let want = by_rows(&content);
                for step in [1_000usize, SCENE_BYTES, 1 << 20] {
                    let mut h = VideoHasher::new();
                    content.chunks(step).for_each(|c| h.update(c));
                    assert_eq!(h.finish(), want, "{scenes} scenes and {tail} by {step}");
                }
            }
        }
    }

    #[test]
    fn a_cover_is_held_to_the_record_it_stands_under() {
        let (a, b, own) = ([1u8; 8], [2u8; 8], [9u8; 8]);
        let mut head = MAGIC.to_vec();
        head.push(1 << 2);
        head.push(100);
        head.extend([9; 4]);
        head.push(2);
        head.extend(b);
        head.extend(a);
        let cover = Cover::read(&head).unwrap();
        assert_eq!(cover.sources, vec![b, a]);
        assert_eq!(cover.fits(100, &own, &[a, b]), Ok(()));
        assert_eq!(cover.fits(101, &own, &[a, b]), Err(FilmError::Content));
        assert_eq!(cover.fits(100, &a, &[a, b]), Err(FilmError::Content));
        assert_eq!(cover.fits(100, &own, &[a]), Err(FilmError::Sources));
        assert_eq!(cover.fits(100, &own, &[a, own]), Err(FilmError::Sources));
        for cut in 0..head.len() {
            assert_eq!(Cover::read(&head[..cut]), Err(FilmError::Cover));
        }
    }

    #[test]
    fn a_cover_has_one_spelling() {
        // One source is not counted, a count is never 0, 1 or 17, and the
        // highest bit says nothing yet.
        for kind in [1u8 << 7, 1 << 6, 1 << 5] {
            let mut head = MAGIC.to_vec();
            head.push(kind);
            head.push(3);
            head.extend([0; 40]);
            assert_eq!(Cover::read(&head), Err(FilmError::Cover));
        }
        for count in [0u8, 1, 17] {
            let mut head = MAGIC.to_vec();
            head.push(1 << 2);
            head.push(3);
            head.extend([0; 4]);
            head.push(count);
            head.extend([0; 200]);
            assert_eq!(Cover::read(&head), Err(FilmError::Cover));
        }
    }
}
