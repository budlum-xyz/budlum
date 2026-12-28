//! Content longer than one object: it is cut into parts, each an ordinary
//! object, and a reference map (codec 28, or a sealed map) copies them back
//! in order. Up to 1 024 parts stand under one map; more go under
//! intermediate maps of 1 024 each, at most three levels deep.
//!
//! A part is raw content: it has no format of its own. A sealed part is
//! sealed under a key derived from its map's content key
//! ([`part_key`]), so one grant of the map opens every part.
//!
//! Reading a map is a stream: each base is viewed, checked against the
//! digest the map names for it, spooled to one temporary file and read by
//! range; the next base replaces it. One segment and one copy chunk are in
//! memory, whatever the content's length.

use super::content_id::{ContentKey, PublicHasher};
use super::fees::{storage_fee_for_epochs, FeeParams, FeeRecord};
use super::ids::ObjectKey;
use super::limits::Profile;
use super::placement::Uneven;
use super::seal::{padme_padded_len, sealed_inner_prefix, sealed_payload_len};
use crate::hash::hash_fields_bytes;
use bud_codec::{BaseReader, CodecError, MapWriter};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Room left under the object ceiling for a part's header and coding.
///
/// Convenience: `src/tests/bud_composite.rs` cuts its parts by it.
pub const PART_HEADROOM: u64 = 1 << 20;

/// Children under one map.
pub const MAP_FANOUT: u64 = 1_024;

/// Levels of maps a composite takes at most.
pub const MAX_LEVELS: u8 = 3;

/// An upper bound on a BOF-1 header prefix.
const HEADER_BOUND: u64 = 256;

const PART_KEY_TAG: &[u8] = b"BDLM_BUD_PART_KEY_V1";

/// Why a composite cannot be built or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompositeError {
    /// No content, or more parts than three levels of maps hold.
    TooLong,
    /// The ceiling leaves no room for a part.
    NoRoom,
    /// The same key names two different contents.
    Inconsistent,
    /// The map coder refused.
    Codec(String),
    /// A base did not view, or its record names another digest.
    Base(String),
    /// A read or a write of the spool or the output failed.
    Io(String),
    /// The rebuilt content is not the content the record names.
    Digest,
}

impl std::fmt::Display for CompositeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong => f.write_str("the content takes more than three levels of maps"),
            Self::NoRoom => f.write_str("the object ceiling leaves no room for a part"),
            Self::Inconsistent => f.write_str("one key names two contents"),
            Self::Codec(e) => write!(f, "map: {e}"),
            Self::Base(e) => write!(f, "base: {e}"),
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Digest => f.write_str("the rebuilt content is not the content the map names"),
        }
    }
}

impl From<CodecError> for CompositeError {
    fn from(e: CodecError) -> Self {
        Self::Codec(format!("{e:?}"))
    }
}

/// Whether content of `content_len` bytes is stored as parts and a map
/// under a ceiling of `max_object_bytes`.
#[must_use]
pub const fn needs_parts(content_len: u64, max_object_bytes: u64) -> bool {
    content_len > max_object_bytes.saturating_sub(PART_HEADROOM)
}

/// The longest object a public part of `len` content bytes codes to: its
/// payload is never longer than the raw bytes.
#[must_use]
pub const fn public_object_bound(len: u64) -> u64 {
    len.saturating_add(HEADER_BOUND)
}

/// The longest object a sealed part of `len` content bytes codes to: the
/// raw bytes behind the inner prefix, padded and sealed.
#[must_use]
pub fn sealed_object_bound(len: u64) -> u64 {
    let prefix = sealed_inner_prefix(len, 0, len).len() as u64;
    let inner = padme_padded_len(prefix.saturating_add(len));
    sealed_payload_len(inner).saturating_add(HEADER_BOUND)
}

/// The content bytes of one part under a ceiling of `max_object_bytes`:
/// `max_object_bytes - 1 MiB`, less for a sealed part so that its worst
/// case (content that does not compress) still fits.
///
/// # Errors
///
/// [`CompositeError::NoRoom`] when the ceiling is at most the headroom.
pub fn part_span(max_object_bytes: u64, sealed: bool) -> Result<u64, CompositeError> {
    let cap = max_object_bytes.saturating_sub(PART_HEADROOM);
    if cap <= HEADER_BOUND {
        return Err(CompositeError::NoRoom);
    }
    if !sealed {
        return Ok(cap);
    }
    // The bound grows with the length: the longest fitting length is found
    // by bisection.
    let (mut lo, mut hi) = (0u64, cap);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if sealed_object_bound(mid) <= cap {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    if lo == 0 {
        return Err(CompositeError::NoRoom);
    }
    Ok(lo)
}

/// How a composite is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompositeShape {
    /// Parts, in content order.
    pub parts: u64,
    /// Levels of maps over them: 1 for up to 1 024 parts.
    pub levels: u8,
}

impl CompositeShape {
    /// The shape of `content_len` bytes cut into parts of `span`.
    ///
    /// # Errors
    ///
    /// [`CompositeError::TooLong`] for no content, a zero span or more
    /// parts than three levels hold.
    pub const fn of(content_len: u64, span: u64) -> Result<Self, CompositeError> {
        if content_len == 0 || span == 0 {
            return Err(CompositeError::TooLong);
        }
        let parts = content_len.div_ceil(span);
        let mut levels = 1u8;
        let mut reach = MAP_FANOUT;
        while parts > reach {
            levels += 1;
            if levels > MAX_LEVELS {
                return Err(CompositeError::TooLong);
            }
            reach = reach.saturating_mul(MAP_FANOUT);
        }
        Ok(Self { parts, levels })
    }

    /// The maps of each level, the lowest first: the last level is one map.
    #[must_use]
    fn maps_per_level(&self) -> Vec<u64> {
        let mut out = Vec::new();
        let mut children = self.parts;
        for _ in 0..self.levels {
            children = children.div_ceil(MAP_FANOUT);
            out.push(children);
        }
        out
    }
}

/// The parts of `content_len` bytes cut at `span`: `(offset, len)` each.
pub fn part_ranges(content_len: u64, span: u64) -> impl Iterator<Item = (u64, u64)> {
    let span = span.max(1);
    (0..content_len.div_ceil(span)).map(move |i| {
        let offset = i * span;
        (offset, span.min(content_len - offset))
    })
}

/// The key of child `index` of a sealed map whose content key is `map_key`.
#[must_use]
pub fn part_key(map_key: &ContentKey, index: u64) -> ContentKey {
    ContentKey(hash_fields_bytes(&[
        PART_KEY_TAG,
        &map_key.0,
        &index.to_le_bytes(),
    ]))
}

/// The key of object `index` at `level` of a sealed composite of `shape`
/// whose top map's content key is `top`: level 0 holds the parts, level
/// `shape.levels` the top map. Each map keys its children from its own key
/// and their place among them.
#[must_use]
pub fn key_at(top: &ContentKey, shape: &CompositeShape, level: u8, index: u64) -> ContentKey {
    let mut key = top.clone();
    for digit in (0..shape.levels.saturating_sub(level)).rev() {
        let width = MAP_FANOUT.saturating_pow(u32::from(digit));
        key = part_key(&key, (index / width) % MAP_FANOUT);
    }
    key
}

/// The key of leaf part `index` of a sealed composite: [`key_at`] level 0.
#[must_use]
pub fn leaf_key(top: &ContentKey, shape: &CompositeShape, index: u64) -> ContentKey {
    key_at(top, shape, 0, index)
}

/// One child a map copies, in content order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapChild {
    /// The child's object key.
    pub key: ObjectKey,
    /// The content digest its record names.
    pub digest: [u8; 32],
    /// Its content length.
    pub len: u64,
    /// The uploader's own object: a part of the map.
    pub own: bool,
}

/// A map ready to register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapPlan {
    /// The map payload.
    pub payload: Vec<u8>,
    /// The content length it rebuilds.
    pub content_len: u64,
    /// The bases, strictly ascending.
    pub bases: Vec<ObjectKey>,
    /// The own bases, as places in `bases`.
    pub parts: Vec<u16>,
}

/// A map that copies `children` whole, one after the other.
///
/// # Errors
///
/// [`CompositeError::TooLong`] for no child or more than 1 024 distinct
/// keys, [`CompositeError::Inconsistent`] for one key named with two
/// contents, and the coder's refusal.
pub fn map_over(children: &[MapChild]) -> Result<MapPlan, CompositeError> {
    let mut distinct: BTreeMap<ObjectKey, &MapChild> = BTreeMap::new();
    for child in children {
        match distinct.get(&child.key) {
            Some(seen) if seen.digest != child.digest || seen.len != child.len => {
                return Err(CompositeError::Inconsistent);
            }
            _ => {
                distinct.insert(child.key, child);
            }
        }
    }
    if distinct.is_empty() || distinct.len() as u64 > MAP_FANOUT {
        return Err(CompositeError::TooLong);
    }
    let bases: Vec<ObjectKey> = distinct.keys().copied().collect();
    let digests: Vec<[u8; 32]> = distinct.values().map(|c| c.digest).collect();
    let mut writer = MapWriter::new(&digests)?;
    for child in children {
        if child.len == 0 {
            continue;
        }
        let place = bases
            .binary_search(&child.key)
            .map_err(|_| CompositeError::Inconsistent)?;
        writer.copy(place as u64, 0, child.len, 0)?;
    }
    let parts = distinct
        .values()
        .enumerate()
        .filter(|(_, c)| c.own)
        .map(|(place, _)| u16::try_from(place).map_err(|_| CompositeError::TooLong))
        .collect::<Result<Vec<u16>, _>>()?;
    let (payload, content_len) = writer.finish()?;
    Ok(MapPlan {
        payload,
        content_len,
        bases,
        parts,
    })
}

/// What a composite costs: every part its own storage, every map its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompositeQuote {
    /// Parts.
    pub parts: u64,
    /// Levels of maps.
    pub levels: u8,
    /// The whole fee, parts and maps, in atoms.
    pub fee_atoms: u64,
}

/// The longest object a map over `children` codes to.
fn map_object_bound(children: u64, sealed: bool) -> u64 {
    // Tag, version, the base count and the entry count, then per child a
    // digest and one copy entry of four varints.
    let payload = 24u64.saturating_add(children.saturating_mul(32 + 1 + 4 * 10));
    if sealed {
        sealed_object_bound(payload)
    } else {
        public_object_bound(payload)
    }
}

/// Price `content_len` bytes stored as parts of `span` and their maps for
/// `lifetime_epochs`, each object at its worst-case length.
///
/// # Errors
///
/// [`CompositeError::TooLong`] as [`CompositeShape::of`], and
/// [`CompositeError::Codec`] for a fee that overflows.
pub fn composite_quote(
    content_len: u64,
    span: u64,
    sealed: bool,
    lifetime_epochs: u64,
    (fees, uneven): (&FeeParams, Option<&Uneven>),
) -> Result<CompositeQuote, CompositeError> {
    let shape = CompositeShape::of(content_len, span)?;
    let fee_of = |object_len: u64| -> Result<u64, CompositeError> {
        let physical = FeeRecord::from_layout(object_len, &Profile::P0, uneven).user_physical_bytes;
        storage_fee_for_epochs(physical, lifetime_epochs, fees)
            .map_err(|e| CompositeError::Codec(format!("fee: {e:?}")))
    };
    let bound = |len: u64| {
        if sealed {
            sealed_object_bound(len)
        } else {
            public_object_bound(len)
        }
    };
    let mut total: u64 = 0;
    let add = |total: u64, fee: u64| {
        total
            .checked_add(fee)
            .ok_or_else(|| CompositeError::Codec(String::from("fee overflow")))
    };
    // Every full part costs the same: one price times their count.
    let full = content_len / span;
    if full > 0 {
        let each = fee_of(bound(span))?;
        total = add(
            total,
            each.checked_mul(full).ok_or(CompositeError::TooLong)?,
        )?;
    }
    let rest = content_len % span;
    if rest > 0 {
        total = add(total, fee_of(bound(rest))?)?;
    }
    let mut children = shape.parts;
    for maps in shape.maps_per_level() {
        let widest = children.min(MAP_FANOUT);
        let each = fee_of(map_object_bound(widest, sealed))?;
        total = add(
            total,
            each.checked_mul(maps).ok_or(CompositeError::TooLong)?,
        )?;
        children = maps;
    }
    Ok(CompositeQuote {
        parts: shape.parts,
        levels: shape.levels,
        fee_atoms: total,
    })
}

/// A view of one base's verified content.
pub trait BaseViewer {
    /// The content digest the record of `key` names.
    ///
    /// # Errors
    ///
    /// The base is unknown or not live.
    fn digest(&mut self, key: &ObjectKey) -> Result<[u8; 32], String>;

    /// Write the verified content of `key`, opened under `content_key` when
    /// it is sealed, to `out`; its length.
    ///
    /// # Errors
    ///
    /// The base does not view.
    fn view(
        &mut self,
        key: &ObjectKey,
        content_key: Option<&ContentKey>,
        out: &mut dyn Write,
    ) -> Result<u64, String>;

    /// Fill `buf` with the content of public base `key` from `offset`
    /// without viewing the whole base, when its codec allows: `Ok(false)`
    /// when it does not and the base is to be viewed whole.
    ///
    /// # Errors
    ///
    /// A read that was possible and failed.
    fn read_range(
        &mut self,
        key: &ObjectKey,
        offset: u64,
        hint: u64,
        buf: &mut [u8],
    ) -> Result<bool, String> {
        let _ = (key, offset, hint, buf);
        Ok(false)
    }
}

/// Verified bytes of one object, read by position.
pub trait ObjectAt {
    /// The object's length.
    fn object_len(&self) -> u64;

    /// Fill `buf` with the object's bytes from `pos`.
    ///
    /// # Errors
    ///
    /// The bytes could not be fetched or did not verify.
    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> Result<(), String>;
}

impl ObjectAt for &[u8] {
    fn object_len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> Result<(), String> {
        let start = usize::try_from(pos).map_err(|e| e.to_string())?;
        let end = start.checked_add(buf.len()).ok_or("range")?;
        buf.copy_from_slice(self.get(start..end).ok_or("past the object")?);
        Ok(())
    }
}

/// An object's header and the position its payload starts at.
///
/// # Errors
///
/// A read that fails or a header that does not decode.
fn object_header<O: ObjectAt + ?Sized>(
    object: &mut O,
) -> Result<(super::bof1::Header, u64), String> {
    let mut head = vec![0u8; usize::try_from(object.object_len().min(512)).unwrap_or(512)];
    object.read_at(0, &mut head)?;
    let (header, used) = super::bof1::Header::decode_prefix(&head).map_err(|e| format!("{e:?}"))?;
    Ok((header, used as u64))
}

/// Fill `buf` with content bytes of a public object from `offset`, reading
/// only what holds them: a raw object (codec 0) straight from its payload,
/// a block frame (codec 27) through `hint`, the payload offset plus one of
/// the block that holds `offset`, decoding that block alone. `Ok(false)`:
/// the object is neither, the hint is 0, or `buf` runs past the block; the
/// caller views the base whole. A wrong hint decodes the wrong bytes, which
/// the map's content digest then refuses.
///
/// # Errors
///
/// A read that fails, or a block that does not decode.
pub fn read_public_range<O: ObjectAt + ?Sized>(
    object: &mut O,
    offset: u64,
    hint: u64,
    buf: &mut [u8],
) -> Result<bool, String> {
    let (header, start) = object_header(object)?;
    let want = buf.len() as u64;
    if header.is_sealed()
        || offset
            .checked_add(want)
            .is_none_or(|e| e > header.content_len)
    {
        return Ok(false);
    }
    match header.codec {
        0 => {
            object.read_at(start + offset, buf)?;
            Ok(true)
        }
        bud_codec::BLOCK_FRAME if hint > 0 => {
            let mut frame = [0u8; 6];
            object.read_at(start, &mut frame)?;
            let block = u64::from(u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]));
            if block == 0 || block > bud_codec::MAX_BLOCK_BYTES {
                return Err("block frame: block size".into());
            }
            let index = offset / block;
            let block_start = index * block;
            let block_len = block.min(header.content_len - block_start);
            if offset + want > block_start + block_len {
                return Ok(false);
            }
            // The map's writer chose the hint: a sum past u64 is a refusal,
            // not an overflow that stops the reader.
            let head_at = start.checked_add(hint - 1).ok_or("block frame: hint")?;
            let body_at = head_at.checked_add(6).ok_or("block frame: hint")?;
            let mut head = [0u8; 6];
            object.read_at(head_at, &mut head)?;
            let codec = u16::from_le_bytes([head[0], head[1]]);
            let len = u64::from(u32::from_le_bytes([head[2], head[3], head[4], head[5]]));
            if len > 2 * bud_codec::MAX_BLOCK_BYTES {
                return Err("block frame: block length".into());
            }
            let mut body = vec![0u8; usize::try_from(len).map_err(|e| e.to_string())?];
            object.read_at(body_at, &mut body)?;
            let decoded = bud_codec::decode_frame_block(codec, &body, block_len)
                .map_err(|e| format!("{e:?}"))?;
            let from = usize::try_from(offset - block_start).map_err(|e| e.to_string())?;
            buf.copy_from_slice(
                decoded
                    .get(from..from + buf.len())
                    .ok_or("block frame: short block")?,
            );
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// A [`BaseReader`] over a map's bases that views each base whole into one
/// spool file, after checking that the base's record names the digest the
/// map names for it, and reads copies from it by range. A sealed map's
/// bases are opened under [`part_key`] of the map's key and the base's
/// place among the bases in first-copied order.
pub struct SpooledBases<'v, V: BaseViewer> {
    viewer: &'v mut V,
    keys: Vec<ObjectKey>,
    digests: Vec<[u8; 32]>,
    map_key: Option<ContentKey>,
    ordinals: BTreeMap<u64, u64>,
    checked: std::collections::BTreeSet<u64>,
    spool_dir: PathBuf,
    current: Option<(u64, std::fs::File, PathBuf)>,
    spooled: u64,
}

impl<'v, V: BaseViewer> SpooledBases<'v, V> {
    /// Bases `keys` (the registry's order) whose map names `digests` (the
    /// same order), spooled under `spool_dir`; `map_key` for a sealed map.
    ///
    /// # Errors
    ///
    /// [`CompositeError::Inconsistent`] when the two lists differ in length.
    pub fn new(
        viewer: &'v mut V,
        keys: Vec<ObjectKey>,
        digests: Vec<[u8; 32]>,
        map_key: Option<ContentKey>,
        spool_dir: &Path,
    ) -> Result<Self, CompositeError> {
        if keys.len() != digests.len() {
            return Err(CompositeError::Inconsistent);
        }
        Ok(Self {
            viewer,
            keys,
            digests,
            map_key,
            ordinals: BTreeMap::new(),
            checked: std::collections::BTreeSet::new(),
            spool_dir: spool_dir.to_path_buf(),
            current: None,
            spooled: 0,
        })
    }

    /// How many bases were spooled so far.
    #[must_use]
    pub const fn spooled(&self) -> u64 {
        self.spooled
    }

    fn drop_current(&mut self) {
        if let Some((_, _, path)) = self.current.take() {
            let _ = std::fs::remove_file(path);
        }
    }

    fn spool(&mut self, index: u64) -> Result<(), CodecError> {
        let fail = |e: String| CodecError::Malformed(format!("reference map base: {e}"));
        if self.current.as_ref().is_some_and(|(i, _, _)| *i == index) {
            return Ok(());
        }
        self.drop_current();
        let place = usize::try_from(index).map_err(|_| fail("index".into()))?;
        let key = *self.keys.get(place).ok_or_else(|| fail("index".into()))?;
        let want = *self
            .digests
            .get(place)
            .ok_or_else(|| fail("index".into()))?;
        if self.viewer.digest(&key).map_err(fail)? != want {
            return Err(fail("the base's record names another content".into()));
        }
        let next = self.ordinals.len() as u64;
        let ordinal = *self.ordinals.entry(index).or_insert(next);
        let content_key = self.map_key.as_ref().map(|k| part_key(k, ordinal));
        let path = self.spool_dir.join(format!(
            ".bud-base-{}-{}",
            hex::encode(key.get(..8).unwrap_or_default()),
            std::process::id()
        ));
        // A sealed base is opened content here: only this account reads it.
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|e| fail(e.to_string()))?;
        let viewed = {
            let mut writer = std::io::BufWriter::new(&mut file);
            let viewed = self.viewer.view(&key, content_key.as_ref(), &mut writer);
            writer.flush().map_err(|e| fail(e.to_string()))?;
            viewed
        };
        if let Err(e) = viewed {
            let _ = std::fs::remove_file(&path);
            return Err(fail(e));
        }
        self.spooled += 1;
        self.current = Some((index, file, path));
        Ok(())
    }
}

impl<V: BaseViewer> Drop for SpooledBases<'_, V> {
    fn drop(&mut self) {
        self.drop_current();
    }
}

impl<V: BaseViewer> SpooledBases<'_, V> {
    /// Read a public base's range without spooling it, when its codec
    /// allows: its record's digest is checked once first.
    fn direct(
        &mut self,
        index: u64,
        offset: u64,
        hint: u64,
        buf: &mut [u8],
    ) -> Result<bool, CodecError> {
        let fail = |e: String| CodecError::Malformed(format!("reference map base: {e}"));
        if self.map_key.is_some() {
            return Ok(false);
        }
        let place = usize::try_from(index).map_err(|_| fail("index".into()))?;
        let key = *self.keys.get(place).ok_or_else(|| fail("index".into()))?;
        if !self.checked.contains(&index) {
            let want = *self
                .digests
                .get(place)
                .ok_or_else(|| fail("index".into()))?;
            if self.viewer.digest(&key).map_err(fail)? != want {
                return Err(fail("the base's record names another content".into()));
            }
            self.checked.insert(index);
        }
        self.viewer
            .read_range(&key, offset, hint, buf)
            .map_err(fail)
    }
}

impl<V: BaseViewer> BaseReader for SpooledBases<'_, V> {
    fn read_hinted(
        &mut self,
        base_index: u64,
        offset: u64,
        hint: u64,
        buf: &mut [u8],
    ) -> Result<(), CodecError> {
        if self
            .current
            .as_ref()
            .is_none_or(|(i, _, _)| *i != base_index)
            && self.direct(base_index, offset, hint, buf)?
        {
            return Ok(());
        }
        self.read(base_index, offset, buf)
    }

    fn read(&mut self, base_index: u64, offset: u64, buf: &mut [u8]) -> Result<(), CodecError> {
        if self
            .current
            .as_ref()
            .is_none_or(|(i, _, _)| *i != base_index)
            && self.direct(base_index, offset, 0, buf)?
        {
            return Ok(());
        }
        self.spool(base_index)?;
        let (_, file, _) = self
            .current
            .as_mut()
            .ok_or_else(|| CodecError::Malformed("reference map base".into()))?;
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.read_exact(buf))
            .map_err(|e| CodecError::Malformed(format!("reference map base: {e}")))
    }
}

/// Rebuild the content of a public map whose verified BOF-1 object is in
/// `object` into `out`, reading copies from `bases`; the rebuilt content
/// must hash to `digest`. Its length.
///
/// # Errors
///
/// [`CompositeError`] for an object that is no public map, a refused map,
/// or content that is not the content named.
pub fn rebuild_public_map<R: Read + Seek, B: BaseReader>(
    mut object: R,
    digest: &[u8; 32],
    bases: &mut B,
    out: &mut dyn Write,
) -> Result<u64, CompositeError> {
    let io = |e: std::io::Error| CompositeError::Io(e.to_string());
    let mut head = [0u8; 512];
    let mut got = 0usize;
    while got < head.len() {
        let n = object
            .read(head.get_mut(got..).unwrap_or_default())
            .map_err(io)?;
        if n == 0 {
            break;
        }
        got += n;
    }
    let (header, used) = super::bof1::Header::decode_prefix(head.get(..got).unwrap_or_default())
        .map_err(|e| CompositeError::Codec(format!("{e:?}")))?;
    if header.is_sealed()
        || header.codec != bud_codec::REFERENCE_MAP
        || header.content_digest != *digest
    {
        return Err(CompositeError::Digest);
    }
    object.seek(SeekFrom::Start(used as u64)).map_err(io)?;
    let mut checked = Hashing {
        out,
        hasher: PublicHasher::new(),
    };
    bud_codec::decode_map(
        object.take(header.payload_len),
        header.content_len,
        bases,
        &mut checked,
    )?;
    let id = checked.hasher.finish();
    if id.digest != *digest || id.len != header.content_len {
        return Err(CompositeError::Digest);
    }
    Ok(id.len)
}

/// Rebuild the content of a sealed map whose verified plaintext (the map
/// itself) is in `plaintext`, reading copies from `bases`. Its length. The
/// parts are sealed and checked each on its own, so the content is.
///
/// # Errors
///
/// [`CompositeError`] for a refused map or a base that does not read.
pub fn rebuild_sealed_map<R: Read + Seek, B: BaseReader>(
    mut plaintext: R,
    bases: &mut B,
    out: &mut dyn Write,
) -> Result<u64, CompositeError> {
    let io = |e: std::io::Error| CompositeError::Io(e.to_string());
    let len = bud_codec::map_content_len(&mut plaintext)?;
    plaintext.seek(SeekFrom::Start(0)).map_err(io)?;
    bud_codec::decode_map(plaintext, len, bases, &mut WriteRef(out))?;
    Ok(len)
}

/// The digests a map payload names, in its base order.
///
/// # Errors
///
/// [`CompositeError::Codec`] for a payload that is no map.
pub fn map_digests<R: Read>(payload: R) -> Result<Vec<[u8; 32]>, CompositeError> {
    let mut head = Vec::new();
    // The base list is at most 1 024 digests behind a short prefix.
    payload
        .take(16 + 32 * MAP_FANOUT)
        .read_to_end(&mut head)
        .map_err(|e| CompositeError::Io(e.to_string()))?;
    Ok(bud_codec::map_bases(&head)?)
}

struct WriteRef<'o>(&'o mut dyn Write);

impl Write for WriteRef<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

struct Hashing<'o> {
    out: &'o mut dyn Write,
    hasher: PublicHasher,
}

impl Write for Hashing<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or_default());
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// The journal of a composite upload that did not finish: beside the
/// source, readable by its owner alone, one line per registered part.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResumeJournal {
    /// The source's length, which the journal is good for.
    pub content_len: u64,
    /// The part length.
    pub span: u64,
    /// Registered parts: index, object key and, for a sealed part, its
    /// salt.
    pub parts: Vec<JournalPart>,
    /// Registered maps, indexed by `ResumeJournal::map_index`.
    #[serde(default)]
    pub maps: Vec<JournalPart>,
    /// The sealed parts are not padded.
    #[serde(default)]
    pub unpadded: bool,
}

/// One registered part.
///
/// Convenience: an entry of `ResumeJournal`, which `src/bin/support/storage_composite.rs` keeps.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JournalPart {
    /// The part's place in content order.
    pub index: u64,
    /// Its object key, hex.
    pub object: String,
    /// The salt it was sealed with, hex; empty for a public part.
    #[serde(default)]
    pub salt: String,
}

impl ResumeJournal {
    /// The journal's path for `source`.
    #[must_use]
    pub fn path_for(source: &Path) -> PathBuf {
        let mut name = source.as_os_str().to_owned();
        name.push(".bud-resume");
        PathBuf::from(name)
    }

    /// The journal at `path`, when one is there for this length and span.
    ///
    /// # Errors
    ///
    /// A journal that does not parse.
    pub fn load(path: &Path, content_len: u64, span: u64) -> Result<Option<Self>, String> {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Ok(None);
        };
        let journal: Self =
            serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok((journal.content_len == content_len && journal.span == span).then_some(journal))
    }

    /// The registered part at `index`.
    #[must_use]
    pub fn part(&self, index: u64) -> Option<&JournalPart> {
        self.parts.iter().find(|p| p.index == index)
    }

    /// The parts still to register, in order.
    #[must_use]
    pub fn missing(&self) -> Vec<u64> {
        let parts = self.content_len.div_ceil(self.span.max(1));
        (0..parts).filter(|i| self.part(*i).is_none()).collect()
    }

    /// Record part `index` as registered.
    pub fn record(&mut self, index: u64, object: &ObjectKey, salt: Option<&[u8]>) {
        self.parts.retain(|p| p.index != index);
        self.parts.push(JournalPart {
            index,
            object: hex::encode(object),
            salt: salt.map(hex::encode).unwrap_or_default(),
        });
        self.parts.sort_by_key(|p| p.index);
    }

    /// The index a map of `level` at place `index` is journaled under.
    #[must_use]
    const fn map_index(level: u8, index: u64) -> u64 {
        ((level as u64) << 48) | (index & ((1 << 48) - 1))
    }

    /// The registered map of `level` at `index`.
    #[must_use]
    pub fn map(&self, level: u8, index: u64) -> Option<&JournalPart> {
        let at = Self::map_index(level, index);
        self.maps.iter().find(|p| p.index == at)
    }

    /// Record a map as registered.
    pub fn record_map(&mut self, level: u8, index: u64, object: &ObjectKey, salt: Option<&[u8]>) {
        let at = Self::map_index(level, index);
        self.maps.retain(|p| p.index != at);
        self.maps.push(JournalPart {
            index: at,
            object: hex::encode(object),
            salt: salt.map(hex::encode).unwrap_or_default(),
        });
        self.maps.sort_by_key(|p| p.index);
    }

    /// The journal as it is written.
    ///
    /// # Errors
    ///
    /// Never in practice: the journal is plain data.
    pub fn encode(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| e.to_string())
    }
}

pub mod refs;

#[cfg(test)]
mod tests;
