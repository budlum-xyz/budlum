//! Streaming upload and view: an object of any length with one segment of
//! it in memory.
//!
//! Upload runs in passes over a source it can open again (a file):
//!
//! 1. The content's id and, block by block, the codec's choice. Coded
//!    blocks go to a spool file, so nothing larger than one 8 MiB block is
//!    held; content the codecs do not shrink is read again from the source.
//!    The BOF-1 header (content length and digest first) is the one the
//!    in-memory path writes.
//! 2. The object's bytes stream through the fountain coder segment by
//!    segment: each segment's symbols and root come out with one segment in
//!    memory, and the object commitment is folded as they pass. The pass is
//!    deterministic, so the record is computed once and the shares are cut
//!    and sent on a second run, segment by segment, as the placement names
//!    them.
//!
//! View runs segment by segment: a segment is recovered from candidate
//! symbols and accepted only when its committed space codes to a root that
//! a path proves under the record's segments root; its bytes then pass
//! through the object parser (header, salt, sealed chunks, inner frame,
//! codec blocks) straight to the output. The object commitment and the
//! content id are checked at the end, and every sealed chunk is
//! authenticated as it opens.
//!
//! Memory is one segment (11.9 MB under P0), its committed symbol space,
//! and one codec block: the same at 4 GiB as at 40 MiB.

use super::bof1::{Bof1Error, CodecId, Flags, Header, CODEC_RAW};
use super::content_id::{ContentId, ContentIdKind, ContentKey, PublicHasher, SealedHasher};
use super::cores::each;
use super::custody::{verify_segment_root, PathStep};
use super::film::{Cover, FilmError, FilmHead, FilmName, VideoHasher};
use super::fountain::verify::{verify_proven_segment, verify_segment, VerifiedSymbol};
use super::fountain::{FountainError, SegmentEncoder, Symbol};
use super::ids::ObjectKey;
use super::limits::{BudLimits, LimitError, Profile};
use super::pipeline::{
    code_committed, ObjectRecord, PipelineError, SpacePlan, MAX_SYMBOLS_PER_SEGMENT,
};
use super::reference::{MapRef, ReferenceFields, Sketch, SketchBuilder};
use super::roots::ObjectRoots;
use super::seal::{
    open_sealed_chunk, padme_padded_len, parse_sealed_inner_prefix, sealed_id_key,
    sealed_inner_prefix, sealed_payload_len, ChunkSealer, Padding, SealBudError, SEAL_AUTH_TAG_LEN,
    SEAL_CHUNK_LEN, SEAL_SALT_LEN,
};
use super::segment::{segment_digest, SegmentHint, SegmentStreamCommitter, Segmentation};
use super::symbol_items::{verify_item_symbol, VerifiedSymbolItem};
use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use zeroize::Zeroize;

/// Content a streaming upload reads more than once.
pub trait Reopen {
    /// The content length in bytes.
    fn content_len(&self) -> u64;
    /// A reader from the first byte.
    ///
    /// # Errors
    ///
    /// The source's error.
    fn reopen(&self) -> io::Result<Box<dyn Read + '_>>;
}

/// A file read in passes.
#[derive(Debug, Clone)]
pub struct FileSource {
    path: PathBuf,
    len: u64,
}

impl FileSource {
    /// The file at `path`, as long as it is now.
    ///
    /// # Errors
    ///
    /// The file's metadata error.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            len: std::fs::metadata(path)?.len(),
        })
    }

    /// Where the file is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Reopen for FileSource {
    fn content_len(&self) -> u64 {
        self.len
    }

    fn reopen(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(io::BufReader::with_capacity(
            1 << 20,
            std::fs::File::open(&self.path)?,
        )))
    }
}

/// `len` bytes of a file from `offset`: one part of a content longer than
/// one object, read in passes like a whole file.
#[derive(Debug, Clone)]
pub struct FileRange {
    path: PathBuf,
    offset: u64,
    len: u64,
}

impl FileRange {
    /// The range `[offset, offset + len)` of the file at `path`.
    ///
    /// # Errors
    ///
    /// The file's metadata error, or [`io::ErrorKind::UnexpectedEof`] when
    /// the file is shorter than the range.
    pub fn open(path: &Path, offset: u64, len: u64) -> io::Result<Self> {
        let file_len = std::fs::metadata(path)?.len();
        if offset.checked_add(len).is_none_or(|end| end > file_len) {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        Ok(Self {
            path: path.to_path_buf(),
            offset,
            len,
        })
    }
}

impl Reopen for FileRange {
    fn content_len(&self) -> u64 {
        self.len
    }

    fn reopen(&self) -> io::Result<Box<dyn Read + '_>> {
        use std::io::Seek;
        let mut file = std::fs::File::open(&self.path)?;
        file.seek(io::SeekFrom::Start(self.offset))?;
        Ok(Box::new(io::BufReader::with_capacity(
            1 << 20,
            file.take(self.len),
        )))
    }
}

impl Reopen for &[u8] {
    fn content_len(&self) -> u64 {
        self.len() as u64
    }

    fn reopen(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(*self))
    }
}

fn io_err(e: &io::Error) -> PipelineError {
    PipelineError::Fountain(FountainError::Io(e.to_string()))
}

/// Where an upload's coded payload waits between its passes: a directory
/// on a node, the browser's private file system in a page.
pub trait Scratch {
    /// A new empty store, gone when dropped.
    ///
    /// # Errors
    ///
    /// The store's error.
    fn create(&self) -> io::Result<Box<dyn ScratchFile>>;
}

/// One store of a [`Scratch`]: written once, then read in passes.
pub trait ScratchFile {
    /// Append `bytes`.
    ///
    /// # Errors
    ///
    /// The store's error, or a write after [`Self::close`].
    fn write(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Finish writing.
    ///
    /// # Errors
    ///
    /// The store's error.
    fn close(&mut self) -> io::Result<()>;
    /// A reader from the first byte.
    ///
    /// # Errors
    ///
    /// The store's error.
    fn reader(&self) -> io::Result<Box<dyn Read + '_>>;
    /// Keep what was written as the file at `keep`.
    ///
    /// # Errors
    ///
    /// The store's error; a store that is no file refuses.
    fn keep(&mut self, keep: &Path) -> io::Result<()> {
        let _ = keep;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// A file of a directory, removed on drop.
struct Spool {
    path: PathBuf,
    writer: Option<io::BufWriter<std::fs::File>>,
    /// The file outlives the store.
    stays: bool,
}

impl Scratch for Path {
    fn create(&self) -> io::Result<Box<dyn ScratchFile>> {
        let name = super::pipeline::fresh_sealed_salt();
        let path = self.join(format!(
            "bud-spool-{}",
            hex::encode(name.get(..8).unwrap_or_default())
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        Ok(Box::new(Spool {
            path,
            writer: Some(io::BufWriter::with_capacity(1 << 20, file)),
            stays: false,
        }))
    }
}

/// The file at `path`, written and closed, as a store: it is removed when
/// the store is dropped.
#[must_use]
pub fn taken(path: PathBuf) -> Box<dyn ScratchFile> {
    Box::new(Spool {
        path,
        writer: None,
        stays: false,
    })
}

/// [`taken`], but the file stays when the store is dropped.
#[must_use]
pub fn held(path: PathBuf) -> Box<dyn ScratchFile> {
    Box::new(Spool {
        path,
        writer: None,
        stays: true,
    })
}

impl Scratch for PathBuf {
    fn create(&self) -> io::Result<Box<dyn ScratchFile>> {
        self.as_path().create()
    }
}

impl ScratchFile for Spool {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(w) => w.write_all(bytes),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn close(&mut self) -> io::Result<()> {
        if let Some(mut w) = self.writer.take() {
            w.flush()?;
        }
        Ok(())
    }

    fn reader(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(io::BufReader::with_capacity(
            1 << 20,
            std::fs::File::open(&self.path)?,
        )))
    }

    fn keep(&mut self, keep: &Path) -> io::Result<()> {
        self.close()?;
        std::fs::rename(&self.path, keep)
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        self.writer = None;
        if !self.stays {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The content id being folded: public or keyed.
#[derive(Clone)]
enum ContentHasher {
    /// Public content; an upload folds its sketch and its name in the same
    /// pass.
    Public(PublicHasher, Option<Box<Marks>>),
    Sealed(SealedHasher),
}

/// What public content is found again by.
#[derive(Clone, Default)]
struct Marks {
    sketch: SketchBuilder,
    /// Only on a chain that carries names.
    name: Option<VideoHasher>,
}

/// The two marks of a content, as its record carries them.
#[derive(Debug, Clone, Copy, Default)]
struct Marked {
    sketch: Option<Sketch>,
    name: Option<FilmName>,
}

impl ContentHasher {
    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Public(h, marks) => {
                h.update(bytes);
                if let Some(marks) = marks {
                    marks.sketch.update(bytes);
                    if let Some(name) = marks.name.as_mut() {
                        name.update(bytes);
                    }
                }
            }
            Self::Sealed(h) => h.update(bytes),
        }
    }

    fn finish(self) -> (ContentId, Marked) {
        match self {
            Self::Public(h, marks) => (
                h.finish(),
                marks.map_or_else(Marked::default, |m| Marked {
                    sketch: m.sketch.finish(),
                    name: m.name.map(VideoHasher::name),
                }),
            ),
            Self::Sealed(h) => (h.finish(), Marked::default()),
        }
    }
}

/// The codec, the spooled payload if there is one, and its length.
type CodedContent = (CodecId, Option<Box<dyn ScratchFile>>, u64);

/// Pass 1: read the content once, fold its id, and code it block by block
/// the way [`bud_codec::select`] codes it in memory. Returns the codec, the
/// spooled payload (`None`: the payload is the content) and its length.
fn code_content(
    source: &dyn Reopen,
    spool_dir: &(impl Scratch + ?Sized),
    hasher: &mut ContentHasher,
) -> Result<CodedContent, PipelineError> {
    let len = source.content_len();
    let mut reader = source.reopen().map_err(|e| io_err(&e))?;
    let block = usize::try_from(bud_codec::MAX_BLOCK_BYTES).map_err(|_| PipelineError::TooLarge)?;
    if len <= bud_codec::MAX_BLOCK_BYTES {
        let mut content = vec![0u8; usize::try_from(len).map_err(|_| PipelineError::TooLarge)?];
        reader.read_exact(&mut content).map_err(|e| io_err(&e))?;
        ensure_end(&mut reader)?;
        hasher.update(&content);
        let selected = bud_codec::select(&content);
        content.zeroize();
        if selected.codec == bud_codec::RAW {
            return Ok((CODEC_RAW, None, len));
        }
        let mut spool = spool_dir.create().map_err(|e| io_err(&e))?;
        spool.write(&selected.payload).map_err(|e| io_err(&e))?;
        spool.close().map_err(|e| io_err(&e))?;
        return Ok((selected.codec, Some(spool), selected.payload.len() as u64));
    }
    // Above one block: the block frame, each block selected on its own,
    // given up for raw once the frame is no shorter than the content.
    let mut spool = Some(spool_dir.create().map_err(|e| io_err(&e))?);
    let mut framed: u64 = 0;
    let mut head = vec![bud_codec::BLOCK_FRAME as u8, bud_codec::FRAME_VERSION];
    head.extend_from_slice(
        &u32::try_from(block)
            .map_err(|_| PipelineError::TooLarge)?
            .to_le_bytes(),
    );
    if let Some(sp) = spool.as_mut() {
        sp.write(&head).map_err(|e| io_err(&e))?;
        framed = head.len() as u64;
    }
    let mut buf = vec![0u8; block];
    let mut left = len;
    while left > 0 {
        let n = usize::try_from(left.min(block as u64)).map_err(|_| PipelineError::TooLarge)?;
        let chunk = buf.get_mut(..n).ok_or(PipelineError::TooLarge)?;
        reader.read_exact(chunk).map_err(|e| io_err(&e))?;
        hasher.update(chunk);
        if let Some(sp) = spool.as_mut() {
            let s = bud_codec::select(chunk);
            let body_len = u32::try_from(s.payload.len()).map_err(|_| PipelineError::TooLarge)?;
            sp.write(&s.codec.to_le_bytes()).map_err(|e| io_err(&e))?;
            sp.write(&body_len.to_le_bytes()).map_err(|e| io_err(&e))?;
            sp.write(&s.payload).map_err(|e| io_err(&e))?;
            framed = framed.saturating_add(6).saturating_add(u64::from(body_len));
            if framed >= len {
                spool = None;
            }
        }
        left -= n as u64;
    }
    buf.zeroize();
    ensure_end(&mut reader)?;
    match spool {
        Some(mut sp) => {
            sp.close().map_err(|e| io_err(&e))?;
            Ok((bud_codec::BLOCK_FRAME, Some(sp), framed))
        }
        None => Ok((CODEC_RAW, None, len)),
    }
}

/// Pass 1 over a content whose payload is written already: its id alone.
fn hash_content(source: &dyn Reopen, hasher: &mut ContentHasher) -> Result<(), PipelineError> {
    let mut reader = source.reopen().map_err(|e| io_err(&e))?;
    let mut left = source.content_len();
    let mut buf = vec![0u8; 1 << 16];
    while left > 0 {
        let n = usize::try_from(left.min(buf.len() as u64)).map_err(|_| PipelineError::TooLarge)?;
        let chunk = buf.get_mut(..n).ok_or(PipelineError::TooLarge)?;
        reader.read_exact(chunk).map_err(|e| io_err(&e))?;
        hasher.update(chunk);
        left -= n as u64;
    }
    buf.zeroize();
    ensure_end(&mut reader)
}

/// Refuse a source longer than it said.
fn ensure_end(reader: &mut dyn Read) -> Result<(), PipelineError> {
    let mut probe = [0u8; 1];
    match reader.read(&mut probe) {
        Ok(0) => Ok(()),
        Ok(_) => Err(PipelineError::Fountain(FountainError::Io(
            "the source is longer than it was".into(),
        ))),
        Err(e) => Err(io_err(&e)),
    }
}

/// Reads bytes through, folding them into a shared hasher.
struct HashingReader<'r> {
    inner: Box<dyn Read + 'r>,
    hasher: Rc<RefCell<ContentHasher>>,
}

impl Read for HashingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher
            .borrow_mut()
            .update(buf.get(..n).unwrap_or_default());
        Ok(n)
    }
}

/// Seals an inner frame as it is read, 64 KiB at a time.
struct SealingReader<'r> {
    inner: Box<dyn Read + 'r>,
    sealer: ChunkSealer,
    left: u64,
    out: Vec<u8>,
    pos: usize,
}

impl Read for SealingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.out.len() {
            if self.left == 0 {
                return Ok(0);
            }
            let n = usize::try_from(self.left.min(SEAL_CHUNK_LEN as u64))
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            let mut plain = vec![0u8; n];
            self.inner.read_exact(&mut plain)?;
            self.out = self
                .sealer
                .seal_next(&plain)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            plain.zeroize();
            self.left -= n as u64;
            self.pos = 0;
        }
        let rest = self.out.get(self.pos..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(rest.get(..n).unwrap_or_default());
        self.pos += n;
        Ok(n)
    }
}

/// The most bytes before the first scene that say what a video leans on.
const FILM_HEAD: u64 = 256;

/// A QR video a writer made of a content, for [`StreamUpload::film`].
pub struct MadeFilm<'f> {
    /// The video's bytes.
    pub file: Box<dyn ScratchFile>,
    /// How many they are.
    pub len: u64,
    /// The public objects it leans on, strictly ascending: what the record
    /// binds. Empty for a sealed content, whatever its cover names.
    pub sources: &'f [ObjectKey],
}

/// Where an upload's payload comes from.
enum Coded<'s, S: Scratch + ?Sized> {
    /// The codec register picks it; the spool goes to the scratch.
    Here(&'s S),
    /// A QR video of so many bytes.
    Film(Box<dyn ScratchFile>, u64),
}

/// An upload coded in passes over its source.
pub struct StreamUpload<'a> {
    source: &'a dyn Reopen,
    sealing: Option<(ContentKey, [u8; SEAL_SALT_LEN])>,
    padding: Padding,
    /// The segment digests, known after the first whole pass.
    digests: RefCell<Vec<[u8; 32]>>,
    content_id: ContentId,
    marks: Marked,
    /// The objects a public QR video leans on.
    sources: Option<MapRef>,
    codec: CodecId,
    spool: Option<Box<dyn ScratchFile>>,
    payload_len: u64,
    header: Header,
    profile: Profile,
    plan: SpacePlan,
    /// The object is the payload alone, with no header before it.
    bare: bool,
}

impl<'a> StreamUpload<'a> {
    /// Seal `source` under `content_key` and `salt` and code it under
    /// `profile`: the object [`super::pipeline::prepare_sealed_upload`]
    /// makes of the same bytes. Runs pass 1; spool files go to `spool_dir`.
    ///
    /// # Errors
    ///
    /// [`PipelineError`] for a refused length, a zero salt, an out-of-range
    /// repair space, or the source's error.
    pub fn sealed(
        source: &'a dyn Reopen,
        content_key: &ContentKey,
        salt: [u8; SEAL_SALT_LEN],
        profile: &Profile,
        limits: &BudLimits,
        symbols_per_segment: impl Into<SpacePlan>,
        spool_dir: &(impl Scratch + ?Sized),
    ) -> Result<Self, PipelineError> {
        if salt == [0u8; SEAL_SALT_LEN] {
            return Err(PipelineError::Seal(SealBudError::EncryptFailed));
        }
        Self::coded(
            source,
            Some((content_key.clone(), salt)),
            profile,
            limits,
            symbols_per_segment.into(),
            Coded::Here(spool_dir),
        )
    }

    /// Code public `source` under `profile`: the object
    /// `super::pipeline::prepare_public_upload` makes of the same bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::sealed`].
    pub fn public(
        source: &'a dyn Reopen,
        profile: &Profile,
        limits: &BudLimits,
        symbols_per_segment: impl Into<SpacePlan>,
        spool_dir: &(impl Scratch + ?Sized),
    ) -> Result<Self, PipelineError> {
        Self::coded(
            source,
            None,
            profile,
            limits,
            symbols_per_segment.into(),
            Coded::Here(spool_dir),
        )
    }

    /// Code `source` as the QR video `film` its writer made of it (codec
    /// 29), sealed under `sealing` or public. The caller has read the
    /// content back from `film`: nothing here can play it.
    ///
    /// # Errors
    ///
    /// As [`Self::sealed`], and [`PipelineError::Film`] for a video of
    /// another length, sources a sealed record may not tell, or a list of
    /// sources its cover does not count.
    pub fn film(
        source: &'a dyn Reopen,
        sealing: Option<(ContentKey, [u8; SEAL_SALT_LEN])>,
        film: MadeFilm<'_>,
        profile: &Profile,
        limits: &BudLimits,
        plan: SpacePlan,
    ) -> Result<Self, PipelineError> {
        if sealing.as_ref().is_some_and(|s| s.1 == [0; SEAL_SALT_LEN]) {
            return Err(PipelineError::Seal(SealBudError::EncryptFailed));
        }
        let mut head = Vec::new();
        film.file
            .reader()
            .and_then(|r| r.take(FILM_HEAD).read_to_end(&mut head))
            .map_err(|e| io_err(&e))?;
        let cover = Cover::read(&head)?;
        let told = if sealing.is_some() {
            0
        } else {
            cover.sources.len()
        };
        if cover.len != source.content_len() {
            return Err(FilmError::Content.into());
        }
        if film.sources.len() != told {
            return Err(FilmError::Sources.into());
        }
        let sources = if told == 0 {
            None
        } else {
            MapRef::of(film.sources)
        };
        let coded: Coded<'_, Path> = Coded::Film(film.file, film.len);
        let mut up = Self::coded(source, sealing, profile, limits, plan, coded)?;
        if up.marks.name.is_some_and(|n| !n.starts_with(&cover.check)) {
            return Err(FilmError::Content.into());
        }
        up.sources = sources;
        Ok(up)
    }

    fn coded<S: Scratch + ?Sized>(
        source: &'a dyn Reopen,
        sealing: Option<(ContentKey, [u8; SEAL_SALT_LEN])>,
        profile: &Profile,
        limits: &BudLimits,
        plan: SpacePlan,
        coded: Coded<'_, S>,
    ) -> Result<Self, PipelineError> {
        let len = source.content_len();
        limits.admit_object(len).map_err(PipelineError::Limit)?;
        if plan.full > MAX_SYMBOLS_PER_SEGMENT {
            return Err(PipelineError::TooManySymbols {
                want: plan.full,
                max: MAX_SYMBOLS_PER_SEGMENT,
            });
        }
        let mut hasher = Self::hasher(sealing.as_ref(), plan.named);
        let (codec, spool, payload_len) = match coded {
            Coded::Here(spool_dir) => code_content(source, spool_dir, &mut hasher)?,
            Coded::Film(file, len) => {
                hash_content(source, &mut hasher)?;
                (bud_codec::QRV, Some(file), len)
            }
        };
        let (content_id, marks) = hasher.finish();
        let header = match &sealing {
            Some(_) => {
                let prefix = sealed_inner_prefix(len, codec, payload_len);
                let inner = padme_padded_len((prefix.len() as u64).saturating_add(payload_len));
                Header {
                    flags: Flags::from_byte(Flags::SEALED)?,
                    profile: Profile::P0.id,
                    codec: CODEC_RAW,
                    dictionary: 0,
                    base: None,
                    content_len: 0,
                    content_digest: content_id.digest,
                    payload_len: sealed_payload_len(inner),
                    prev_object: None,
                    context_manifest: None,
                }
            }
            None => Header {
                flags: Flags::default(),
                profile: Profile::P0.id,
                codec,
                dictionary: 0,
                base: None,
                content_len: len,
                content_digest: content_id.digest,
                payload_len,
                prev_object: None,
                context_manifest: None,
            },
        };
        Ok(Self {
            source,
            sealing,
            padding: Padding::Padme,
            digests: RefCell::default(),
            content_id,
            marks,
            sources: None,
            codec,
            spool,
            payload_len,
            header,
            profile: *profile,
            plan,
            bare: false,
        })
    }

    /// Code `source` as it is, with no object header: the parity object of
    /// an outer code ([`super::outer`]), whose segments must start where
    /// its rows do.
    ///
    /// # Errors
    ///
    /// As [`Self::sealed`].
    pub fn bare(
        source: &'a dyn Reopen,
        profile: &Profile,
        limits: &BudLimits,
        plan: SpacePlan,
    ) -> Result<Self, PipelineError> {
        let len = source.content_len();
        limits.admit_object(len).map_err(PipelineError::Limit)?;
        let mut hasher = PublicHasher::new();
        let mut reader = source.reopen().map_err(|e| io_err(&e))?.take(len);
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = reader.read(&mut buf).map_err(|e| io_err(&e))?;
            if n == 0 {
                break;
            }
            hasher.update(buf.get(..n).unwrap_or_default());
        }
        let content_id = hasher.finish();
        Ok(Self {
            source,
            sealing: None,
            padding: Padding::None,
            digests: RefCell::default(),
            content_id,
            marks: Marked::default(),
            sources: None,
            codec: CODEC_RAW,
            spool: None,
            payload_len: len,
            header: Header {
                flags: Flags::default(),
                profile: Profile::P0.id,
                codec: CODEC_RAW,
                dictionary: 0,
                base: None,
                content_len: len,
                content_digest: content_id.digest,
                payload_len: len,
                prev_object: None,
                context_manifest: None,
            },
            profile: *profile,
            plan,
            bare: true,
        })
    }

    /// The bytes before the payload.
    fn prefix(&self) -> Vec<u8> {
        if self.bare {
            Vec::new()
        } else {
            self.header.encode_prefix()
        }
    }

    /// Read the object segment by segment without coding it.
    ///
    /// # Errors
    ///
    /// The source's error, or `visit`'s.
    pub fn for_each_segment_bytes<F>(&self, mut visit: F) -> Result<(), PipelineError>
    where
        F: FnMut(&[u8]) -> Result<(), PipelineError>,
    {
        let seg = Segmentation::new(self.object_len(), &self.profile)
            .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
        let check = Rc::new(RefCell::new(Self::hasher(self.sealing.as_ref(), false)));
        let mut reader = self.object_reader(&check)?;
        let mut buf = Vec::new();
        for index in 0..seg.count() {
            let len = usize::try_from(seg.len(index).ok_or(PipelineError::TooLarge)?)
                .map_err(|_| PipelineError::TooLarge)?;
            buf.resize(len, 0);
            reader.read_exact(&mut buf).map_err(|e| io_err(&e))?;
            visit(&buf)?;
        }
        buf.zeroize();
        Ok(())
    }

    /// The same upload under `padding`. Only a sealed upload is padded:
    /// public content is unchanged.
    ///
    /// # Errors
    ///
    /// [`PipelineError`] when the header refuses its flags.
    pub fn padded(mut self, padding: Padding) -> Result<Self, PipelineError> {
        if self.sealing.is_some() {
            self.padding = padding;
            self.header.flags = Flags::from_byte(Flags::SEALED | padding.flag())?;
            self.header.payload_len = sealed_payload_len(padding.frame_len(self.frame_used()));
        }
        Ok(self)
    }

    /// The inner frame's bytes before its padding.
    fn frame_used(&self) -> u64 {
        let prefix = sealed_inner_prefix(self.source.content_len(), self.codec, self.payload_len);
        (prefix.len() as u64).saturating_add(self.payload_len)
    }

    fn hasher(sealing: Option<&(ContentKey, [u8; SEAL_SALT_LEN])>, named: bool) -> ContentHasher {
        match sealing {
            Some((key, salt)) => {
                ContentHasher::Sealed(SealedHasher::new(&sealed_id_key(key, salt)))
            }
            None => ContentHasher::Public(
                PublicHasher::new(),
                Some(Box::new(Marks {
                    sketch: SketchBuilder::new(),
                    name: named.then(VideoHasher::new),
                })),
            ),
        }
    }

    /// The content id: for a sealed object its keyed digest and its length,
    /// which the wallet keeps; the record carries the digest alone.
    #[must_use]
    pub const fn content_id(&self) -> ContentId {
        self.content_id
    }

    /// The BOF-1 object length.
    #[must_use]
    pub fn object_len(&self) -> u64 {
        (self.prefix().len() as u64).saturating_add(self.header.payload_len)
    }

    /// The object's bytes, read once from the start. A payload read again
    /// from the source is checked against the content id at its end.
    fn object_reader(
        &self,
        check: &Rc<RefCell<ContentHasher>>,
    ) -> Result<Box<dyn Read + '_>, PipelineError> {
        let head = io::Cursor::new(self.prefix());
        let body: Box<dyn Read + '_> = match &self.spool {
            Some(spool) => spool.reader().map_err(|e| io_err(&e))?,
            None => Box::new(HashingReader {
                inner: self.source.reopen().map_err(|e| io_err(&e))?,
                hasher: Rc::clone(check),
            }),
        };
        let body = body.take(self.payload_len);
        match &self.sealing {
            None => Ok(Box::new(head.chain(body))),
            Some((key, salt)) => {
                let prefix =
                    sealed_inner_prefix(self.source.content_len(), self.codec, self.payload_len);
                let used = self.frame_used();
                let inner_len = self.padding.frame_len(used);
                let inner = io::Cursor::new(prefix)
                    .chain(body)
                    .chain(io::repeat(0).take(inner_len - used));
                let sealer = ChunkSealer::new(key, salt, &self.content_id.digest, inner_len)?;
                Ok(Box::new(head.chain(io::Cursor::new(salt.to_vec())).chain(
                    SealingReader {
                        inner: Box::new(inner),
                        sealer,
                        left: inner_len,
                        out: Vec::new(),
                        pos: 0,
                    },
                )))
            }
        }
    }

    /// Pass 2: stream the object segment by segment, handing `visit` each
    /// segment's committed symbols (ESI order) and their root. Returns the
    /// object commitment. Every run yields the same symbols.
    ///
    /// # Errors
    ///
    /// [`PipelineError`] for a repair space that does not fit a segment, a
    /// coding error, a source that changed since pass 1, or `visit`'s error.
    pub fn for_each_segment<F>(&self, mut visit: F) -> Result<[u8; 32], PipelineError>
    where
        F: FnMut(u64, &[Symbol], &[u8; 32]) -> Result<(), PipelineError>,
    {
        let mut pass = self.pass()?;
        while let Some((index, symbols, root)) = pass.next_segment()? {
            visit(index, &symbols, &root)?;
        }
        pass.finish()
    }

    /// A pass over the object that hands out one coded segment when it is
    /// asked for the next: what an uploader that waits between segments
    /// reads. [`Self::for_each_segment`] is this pass run to its end.
    ///
    /// # Errors
    ///
    /// As [`Self::for_each_segment`].
    pub fn pass(&self) -> Result<SegmentPass<'_>, PipelineError> {
        let object_len = self.object_len();
        let seg = Segmentation::new(object_len, &self.profile)
            .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
        let check = Rc::new(RefCell::new(Self::hasher(self.sealing.as_ref(), false)));
        Ok(SegmentPass {
            seg,
            reader: Some(self.object_reader(&check)?),
            check,
            committer: Some(
                SegmentStreamCommitter::new(object_len, &self.profile)
                    .ok_or(PipelineError::TooLarge)?,
            ),
            next: 0,
            buf: Vec::new(),
            content_id: self.content_id,
            digests: &self.digests,
            rereads: self.spool.is_none(),
            profile: self.profile,
            plan: self.plan,
        })
    }

    /// The digest hint of `segment` for its holders. `None` before a pass
    /// over the whole object ([`Self::record`]).
    #[must_use]
    pub fn segment_hint(&self, segment: u64) -> Option<SegmentHint> {
        SegmentHint::of(&self.digests.borrow(), segment)
    }

    /// Every segment's digest. Empty before a pass over the whole object.
    #[must_use]
    pub fn segment_digests(&self) -> Vec<[u8; 32]> {
        self.digests.borrow().clone()
    }

    /// Give up the coder but keep the object of a public upload: its first
    /// bytes, whether its payload was moved to the file `keep` (a payload
    /// that is the source itself stays where it is), and the payload's
    /// length.
    ///
    /// # Errors
    ///
    /// The file system's error, and [`io::ErrorKind::InvalidInput`] for a
    /// sealed upload, whose bytes are nowhere but in its passes.
    pub fn into_stored(mut self, keep: &Path) -> io::Result<(Vec<u8>, bool, u64)> {
        if self.sealing.is_some() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let moved = match self.spool.as_mut() {
            Some(spool) => {
                spool.keep(keep)?;
                true
            }
            None => false,
        };
        Ok((self.prefix(), moved, self.payload_len))
    }

    /// The record to register and every segment root, from one pass.
    ///
    /// # Errors
    ///
    /// As [`Self::for_each_segment`].
    pub fn record(&self) -> Result<(ObjectRecord, Vec<[u8; 32]>), PipelineError> {
        let mut roots = Vec::new();
        self.for_each_segment(|_, _, root| {
            roots.push(*root);
            Ok(())
        })?;
        Ok((self.record_of(&roots)?, roots))
    }

    /// What a public QR video's registration shows of it: the first symbol
    /// with its paths, from the roots a whole [`Self::pass`] handed out. The
    /// first segment is coded once more.
    ///
    /// # Errors
    ///
    /// [`PipelineError::Film`] for an object that is no public video, and as
    /// [`Self::for_each_segment`].
    pub fn film_head(&self, roots: &[[u8; 32]]) -> Result<FilmHead, PipelineError> {
        if self.header.codec != bud_codec::QRV {
            return Err(FilmError::Cover.into());
        }
        let first = self.pass()?.next_segment()?;
        let (_, symbols, _) = first.ok_or(PipelineError::SegmentMissing(0))?;
        let leaves = super::custody::symbol_leaves(&symbols);
        symbols
            .first()
            .and_then(|s| FilmHead::of(&s.data, &leaves, roots))
            .ok_or(PipelineError::SegmentMissing(0))
    }

    /// The record to register, from the segment roots a whole
    /// [`Self::pass`] handed out.
    ///
    /// # Errors
    ///
    /// [`PipelineError::CommitmentMismatch`] before a finished pass.
    pub fn record_of(&self, roots: &[[u8; 32]]) -> Result<ObjectRecord, PipelineError> {
        let digests = self.digests.borrow();
        if digests.is_empty() || digests.len() != roots.len() {
            return Err(PipelineError::CommitmentMismatch);
        }
        let commitment = super::segment::object_commitment(&digests);
        let content_id = match self.sealing {
            Some(_) => ContentId {
                kind: ContentIdKind::Sealed,
                digest: self.content_id.digest,
                len: 0,
            },
            None => self.content_id,
        };
        let last = Segmentation::new(self.object_len(), &self.profile)
            .map(|s| s.last_source_symbols())
            .and_then(|k| u32::try_from(k).ok())
            .ok_or(PipelineError::TooLarge)?;
        Ok(ObjectRecord {
            content_id,
            object_len: self.object_len(),
            commitment,
            profile: self.profile,
            codec: self.header.codec,
            symbols_per_segment: self.plan.full,
            segments_root: super::custody::segments_root(roots),
            reference: ReferenceFields {
                // No delta stands on a video: it is found by its traces.
                sketch: self.marks.sketch.filter(|_| self.codec != bud_codec::QRV),
                name: self.marks.name,
                map: self.sources,
                ..ReferenceFields::default()
            },
            class: self.plan.class,
            placement_rule: self.plan.rule,
            tail_symbols: self.plan.tail(last)?,
        })
    }
}

/// One pass over an upload's object ([`StreamUpload::pass`]).
///
/// Convenience: what `pass` returns; `src/bin/support/storage_cli.rs` uploads
/// with it.
pub struct SegmentPass<'u> {
    seg: Segmentation,
    reader: Option<Box<dyn Read + 'u>>,
    check: Rc<RefCell<ContentHasher>>,
    committer: Option<SegmentStreamCommitter>,
    next: u64,
    buf: Vec<u8>,
    content_id: ContentId,
    digests: &'u RefCell<Vec<[u8; 32]>>,
    /// The payload is read from the source again, so its digest is checked.
    rereads: bool,
    profile: Profile,
    plan: SpacePlan,
}

/// One coded segment: its index, its committed symbols and their root.
type CodedSegment = (u64, Vec<Symbol>, [u8; 32]);

impl SegmentPass<'_> {
    /// How many segments the object has.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.seg.count()
    }

    /// The next segment's index, committed symbols and symbol root; `None`
    /// past the last one.
    ///
    /// # Errors
    ///
    /// A coding error or the source's.
    pub fn next_segment(&mut self) -> Result<Option<CodedSegment>, PipelineError> {
        let index = self.next;
        if index >= self.seg.count() {
            return Ok(None);
        }
        let len = usize::try_from(self.seg.len(index).ok_or(PipelineError::TooLarge)?)
            .map_err(|_| PipelineError::TooLarge)?;
        self.buf.resize(len, 0);
        self.reader
            .as_mut()
            .ok_or(PipelineError::TooLarge)?
            .read_exact(&mut self.buf)
            .map_err(|e| io_err(&e))?;
        self.committer
            .as_mut()
            .ok_or(PipelineError::TooLarge)?
            .push(&self.buf)
            .map_err(|_| PipelineError::CommitmentMismatch)?;
        let enc = SegmentEncoder::new(index, &self.buf, &self.profile)?;
        // The coder's state goes before the caller sees the symbols: at
        // most the segment and its symbols are held while it works.
        let (symbols, root) = code_committed(&enc, &self.plan)?;
        self.next += 1;
        Ok(Some((index, symbols, root)))
    }

    /// The object's commitment, once every segment was handed out.
    ///
    /// # Errors
    ///
    /// [`PipelineError::CommitmentMismatch`] for an unfinished pass, and an
    /// error for a source that changed since it was first read.
    pub fn finish(mut self) -> Result<[u8; 32], PipelineError> {
        if self.next < self.seg.count() {
            return Err(PipelineError::CommitmentMismatch);
        }
        self.reader = None;
        if self.rereads {
            let reread = self.check.borrow().clone().finish().0;
            if reread != self.content_id {
                return Err(PipelineError::Fountain(FountainError::Io(
                    "the source changed since it was first read".into(),
                )));
            }
        }
        let (commitment, digests) = self
            .committer
            .take()
            .ok_or(PipelineError::TooLarge)?
            .finish_with_digests()
            .map_err(|_| PipelineError::CommitmentMismatch)?;
        self.digests.replace(digests);
        Ok(commitment)
    }
}

impl Drop for SegmentPass<'_> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// What a reader fetched of one segment: candidate symbols, and the roots
/// holders named for it with their paths to the record's segments root.
#[derive(Debug, Clone, Default)]
pub struct SegmentFetch {
    /// Candidate symbols without a proof, checked by recovery.
    pub symbols: Vec<Symbol>,
    /// Symbols with their custody proofs, each checked on its own.
    pub items: Vec<VerifiedSymbolItem>,
    /// Claimed segment roots and their paths.
    pub roots: Vec<([u8; 32], Vec<PathStep>)>,
}

impl SegmentFetch {
    /// Whether nothing was fetched.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.symbols.is_empty() && self.items.is_empty()
    }

    /// Every symbol, its proof dropped.
    #[must_use]
    pub fn into_symbols(self) -> Vec<Symbol> {
        let mut all: Vec<Symbol> = self.items.into_iter().map(|i| i.symbol).collect();
        all.extend(self.symbols);
        all
    }
}

/// View `record` segment by segment, writing its content to `out`. `fetch`
/// is asked for each segment in order. Returns the content length.
///
/// A sealed object opens with `key`. Bytes reach `out` as each segment is
/// accepted: a caller writes to a temporary file and keeps it only on
/// success.
///
/// # Errors
///
/// [`PipelineError`]: a segment no proven root accepts, an object that does
/// not parse or match its record, a chunk that does not open, content that
/// does not match its id, `fetch`'s or the output's error.
pub fn view_stream<F>(
    record: &ObjectRecord,
    key: Option<&ContentKey>,
    out: &mut dyn Write,
    mut fetch: F,
) -> Result<u64, PipelineError>
where
    F: FnMut(u64) -> Result<SegmentFetch, PipelineError>,
{
    let mut view = ObjectView::new(record, key)?;
    while let Some(index) = view.wants() {
        view.push(fetch(index)?, out)?;
    }
    view.finish(out)
}

/// [`view_stream`] of an object that may be a QR video: what reached `out`
/// is then the video, still to be played.
///
/// # Errors
///
/// As [`view_stream`].
pub fn view_stream_or_film<F>(
    record: &ObjectRecord,
    key: Option<&ContentKey>,
    out: &mut dyn Write,
    mut fetch: F,
) -> Result<Seen, PipelineError>
where
    F: FnMut(u64) -> Result<SegmentFetch, PipelineError>,
{
    let mut view = ObjectView::new(record, key)?;
    while let Some(index) = view.wants() {
        view.push(fetch(index)?, out)?;
    }
    view.finish_or_film(out)
}

/// What a view wrote.
#[derive(Debug)]
pub enum Seen {
    /// The content, held to its id: so many bytes.
    Content(u64),
    /// A QR video (codec 29). The bytes are the object's; the content is
    /// not known before the machine has played them.
    Film(Box<HeldFilm>),
}

/// A QR video read from its object: what its content must be.
pub struct HeldFilm {
    /// Bytes of the content.
    pub content_len: u64,
    digest: [u8; 32],
    hasher: ContentHasher,
}

impl std::fmt::Debug for HeldFilm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldFilm")
            .field("content_len", &self.content_len)
            .finish_non_exhaustive()
    }
}

impl HeldFilm {
    /// Hold what the machine played to the object's content id.
    ///
    /// # Errors
    ///
    /// [`PipelineError::ContentMismatch`] for any other content, and the
    /// reader's error.
    pub fn accept(mut self, played: &mut dyn Read) -> Result<u64, PipelineError> {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = played.read(&mut buf).map_err(|e| io_err(&e))?;
            if n == 0 {
                break;
            }
            self.hasher.update(buf.get(..n).unwrap_or_default());
        }
        buf.zeroize();
        let id = self.hasher.finish().0;
        if id.digest == self.digest && id.len == self.content_len {
            Ok(id.len)
        } else {
            Err(PipelineError::ContentMismatch)
        }
    }
}

/// A view handed its segments from outside: a page asks the network for one
/// while nothing of the view runs, then pushes it. [`view_stream`] is this
/// view run to its end.
pub struct ObjectView<'k> {
    record: &'k ObjectRecord,
    seg: Segmentation,
    committer: SegmentStreamCommitter,
    parser: ObjectParser<'k>,
    next: u64,
}

impl<'k> ObjectView<'k> {
    /// A view of `record`, opened with `key` when it is sealed.
    ///
    /// # Errors
    ///
    /// [`PipelineError`] for a record that names no segmentation or too many
    /// symbols a segment.
    pub fn new(
        record: &'k ObjectRecord,
        key: Option<&'k ContentKey>,
    ) -> Result<Self, PipelineError> {
        if record.spaces().widest() > MAX_SYMBOLS_PER_SEGMENT {
            return Err(PipelineError::TooManySymbols {
                want: record.spaces().widest(),
                max: MAX_SYMBOLS_PER_SEGMENT,
            });
        }
        Ok(Self {
            record,
            seg: Segmentation::new(record.object_len, &record.profile)
                .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?,
            committer: SegmentStreamCommitter::new(record.object_len, &record.profile)
                .ok_or(PipelineError::TooLarge)?,
            parser: ObjectParser::new(record, key),
            next: 0,
        })
    }

    /// The segment [`Self::push`] takes next; `None` after the last one.
    #[must_use]
    pub const fn wants(&self) -> Option<u64> {
        if self.next < self.seg.count() {
            Some(self.next)
        } else {
            None
        }
    }

    /// Check what was fetched of the wanted segment and write the content it
    /// completes to `out`.
    ///
    /// # Errors
    ///
    /// As [`view_stream`]. After too few symbols
    /// ([`PipelineError::SegmentMissing`]) the same segment may be pushed
    /// again with more.
    pub fn push(
        &mut self,
        fetched: SegmentFetch,
        out: &mut dyn Write,
    ) -> Result<(), PipelineError> {
        let index = self.wants().ok_or(PipelineError::TooLarge)?;
        let mut once = Some(fetched);
        let mut fetch = |_| Ok(once.take().unwrap_or_default());
        let segment = fetch_segment_bytes(self.record, &self.seg, index, &mut fetch, true)?;
        self.committer
            .push(&segment)
            .map_err(|_| PipelineError::CommitmentMismatch)?;
        self.next += 1;
        self.parser.feed(&segment, out)
    }

    /// Hold the whole to the record and write the last bytes. Its content
    /// length.
    ///
    /// # Errors
    ///
    /// As [`view_stream`].
    pub fn finish(self, out: &mut dyn Write) -> Result<u64, PipelineError> {
        content_of(self.finish_or_film(out)?)
    }

    /// Whether the object is a QR video; `None` before the bytes that say
    /// so were pushed.
    #[must_use]
    pub fn is_film(&self) -> Option<bool> {
        let sink = self
            .parser
            .public
            .as_ref()
            .or_else(|| self.parser.inner.as_ref()?.sink.as_ref())?;
        Some(sink.codec == bud_codec::QRV)
    }

    /// [`Self::finish`] of an object that may be a QR video.
    ///
    /// # Errors
    ///
    /// As [`view_stream`].
    pub fn finish_or_film(self, out: &mut dyn Write) -> Result<Seen, PipelineError> {
        if self
            .committer
            .finish()
            .map_err(|_| PipelineError::CommitmentMismatch)?
            != self.record.commitment
        {
            return Err(PipelineError::CommitmentMismatch);
        }
        self.parser.finish(out)
    }
}

/// View `record` from its object bytes read from `object`.
///
/// `object` is a file rebuilt from frames, read segment by segment; the
/// content goes to `out`. The bytes are held to the record's commitment as they pass and the content
/// to its id; nothing is trusted before the end, so `out` is a temporary
/// file kept only on success. Returns the content length.
///
/// # Errors
///
/// As [`view_stream`], and the reader's error.
pub fn view_object_reader(
    record: &ObjectRecord,
    key: Option<&ContentKey>,
    object: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<u64, PipelineError> {
    content_of(view_object_reader_or_film(record, key, object, out)?)
}

/// The length of a content that was written, never a video in its place.
fn content_of(seen: Seen) -> Result<u64, PipelineError> {
    match seen {
        Seen::Content(len) => Ok(len),
        Seen::Film(_) => Err(PipelineError::NeedsMachine),
    }
}

/// [`view_object_reader`] of an object that may be a QR video.
///
/// # Errors
///
/// As [`view_object_reader`].
pub fn view_object_reader_or_film(
    record: &ObjectRecord,
    key: Option<&ContentKey>,
    object: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<Seen, PipelineError> {
    let seg = Segmentation::new(record.object_len, &record.profile)
        .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
    let mut committer = SegmentStreamCommitter::new(record.object_len, &record.profile)
        .ok_or(PipelineError::TooLarge)?;
    let mut parser = ObjectParser::new(record, key);
    let mut buf: Vec<u8> = Vec::new();
    for index in 0..seg.count() {
        let len = seg.len(index).ok_or(PipelineError::TooLarge)?;
        buf.clear();
        buf.resize(
            usize::try_from(len).map_err(|_| PipelineError::TooLarge)?,
            0,
        );
        object.read_exact(&mut buf).map_err(|e| io_err(&e))?;
        committer
            .push(&buf)
            .map_err(|_| PipelineError::CommitmentMismatch)?;
        parser.feed(&buf, out)?;
    }
    if committer
        .finish()
        .map_err(|_| PipelineError::CommitmentMismatch)?
        != record.commitment
    {
        return Err(PipelineError::CommitmentMismatch);
    }
    parser.finish(out)
}

/// The verified bytes of an object, segment by segment into `out`, each
/// segment accepted only under a root its path proves and the whole held to
/// the record's commitment: what a reader of a reference map spools to
/// decode the map from. Returns the object length.
///
/// # Errors
///
/// As [`view_stream`].
pub fn object_stream<F>(
    record: &ObjectRecord,
    out: &mut dyn Write,
    mut fetch: F,
) -> Result<u64, PipelineError>
where
    F: FnMut(u64) -> Result<SegmentFetch, PipelineError>,
{
    if record.spaces().widest() > MAX_SYMBOLS_PER_SEGMENT {
        return Err(PipelineError::TooManySymbols {
            want: record.spaces().widest(),
            max: MAX_SYMBOLS_PER_SEGMENT,
        });
    }
    let seg = Segmentation::new(record.object_len, &record.profile)
        .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
    let count = seg.count();
    let mut committer = SegmentStreamCommitter::new(record.object_len, &record.profile)
        .ok_or(PipelineError::TooLarge)?;
    for index in 0..count {
        let segment = fetch_segment_bytes(record, &seg, index, &mut fetch, true)?;
        committer
            .push(&segment)
            .map_err(|_| PipelineError::CommitmentMismatch)?;
        write_out(out, &segment)?;
    }
    if committer
        .finish()
        .map_err(|_| PipelineError::CommitmentMismatch)?
        != record.commitment
    {
        return Err(PipelineError::CommitmentMismatch);
    }
    Ok(record.object_len)
}

/// The verified bytes of an object as a reader: each segment is fetched
/// when the reader reaches it and accepted only under a root its path
/// proves, and the whole is held to the record's commitment before the
/// last segment's bytes are handed out. One segment in memory. What a
/// server streams an object's text or frames from.
pub struct VerifiedObjectReader<F> {
    record: ObjectRecord,
    seg: Segmentation,
    fetch: F,
    next: u64,
    buf: Vec<u8>,
    pos: usize,
    committer: Option<SegmentStreamCommitter>,
}

impl<F> VerifiedObjectReader<F>
where
    F: FnMut(u64) -> Result<SegmentFetch, PipelineError>,
{
    /// A reader of `record`'s object whose segments `fetch` answers.
    ///
    /// # Errors
    ///
    /// [`PipelineError`] for a record that names no segmentation or too
    /// many symbols a segment.
    pub fn new(record: ObjectRecord, fetch: F) -> Result<Self, PipelineError> {
        if record.spaces().widest() > MAX_SYMBOLS_PER_SEGMENT {
            return Err(PipelineError::TooManySymbols {
                want: record.spaces().widest(),
                max: MAX_SYMBOLS_PER_SEGMENT,
            });
        }
        let seg = Segmentation::new(record.object_len, &record.profile)
            .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
        let committer = SegmentStreamCommitter::new(record.object_len, &record.profile)
            .ok_or(PipelineError::TooLarge)?;
        Ok(Self {
            record,
            seg,
            fetch,
            next: 0,
            buf: Vec::new(),
            pos: 0,
            committer: Some(committer),
        })
    }

    /// The object's header, read from its first segment before any byte is
    /// handed out.
    ///
    /// # Errors
    ///
    /// [`PipelineError`] for a first segment no proven root accepts, a
    /// header that does not parse, or ([`PipelineError::Unverified`]) a
    /// reader already past its start.
    pub fn header(&mut self) -> Result<Header, PipelineError> {
        if self.next == 0 {
            self.load()?;
        }
        if self.next != 1 || self.pos != 0 {
            return Err(PipelineError::Unverified);
        }
        Header::decode_prefix(&self.buf)
            .map(|(h, _)| h)
            .map_err(PipelineError::Object)
    }

    /// Fetch and accept the next segment; `false` past the last one.
    fn load(&mut self) -> Result<bool, PipelineError> {
        if self.next >= self.seg.count() {
            return Ok(false);
        }
        let bytes = fetch_verified_segment(&self.record, &self.seg, self.next, &mut self.fetch)?;
        let committer = self
            .committer
            .as_mut()
            .ok_or(PipelineError::CommitmentMismatch)?;
        committer
            .push(&bytes)
            .map_err(|_| PipelineError::CommitmentMismatch)?;
        self.next += 1;
        if self.next == self.seg.count() {
            let made = self
                .committer
                .take()
                .ok_or(PipelineError::CommitmentMismatch)?
                .finish()
                .map_err(|_| PipelineError::CommitmentMismatch)?;
            if made != self.record.commitment {
                return Err(PipelineError::CommitmentMismatch);
            }
        }
        self.buf = bytes;
        self.pos = 0;
        Ok(true)
    }
}

impl<F> Read for VerifiedObjectReader<F>
where
    F: FnMut(u64) -> Result<SegmentFetch, PipelineError>,
{
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.buf.len() {
            if !self
                .load()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?
            {
                return Ok(0);
            }
        }
        let rest = self.buf.get(self.pos..).unwrap_or_default();
        let n = rest.len().min(out.len());
        out.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(rest.get(..n).unwrap_or_default());
        self.pos += n;
        Ok(n)
    }
}

/// The bytes of segment `index` of `record`, from the symbols `fetch`
/// answers, accepted on their own: a caller hands them out before it saw
/// the rest of the object.
///
/// # Errors
///
/// [`PipelineError::SegmentMissing`] when nothing proven decodes, and
/// [`PipelineError::CommitmentMismatch`] when the record's two commitments
/// name different bytes.
pub fn fetch_verified_segment<F>(
    record: &ObjectRecord,
    seg: &Segmentation,
    index: u64,
    fetch: &mut F,
) -> Result<Vec<u8>, PipelineError>
where
    F: FnMut(u64) -> Result<SegmentFetch, PipelineError>,
{
    fetch_segment_bytes(record, seg, index, fetch, false)
}

/// [`fetch_verified_segment`]; with `whole`, for a caller that holds the
/// whole object to its commitment before it keeps a byte.
///
/// Symbols that pass their own path are put together first, which codes
/// nothing. Source symbols settle the bytes; bytes decoded with repair
/// symbols are settled by a digest hint that leads to the commitment, or,
/// with `whole`, by the check at the end. Otherwise the segment's space is
/// coded again and held to its root.
fn fetch_segment_bytes<F>(
    record: &ObjectRecord,
    seg: &Segmentation,
    index: u64,
    fetch: &mut F,
    whole: bool,
) -> Result<Vec<u8>, PipelineError>
where
    F: FnMut(u64) -> Result<SegmentFetch, PipelineError>,
{
    let count = seg.count();
    let len = seg.len(index).ok_or(PipelineError::TooLarge)?;
    let mut fetched = fetch(index)?;
    let roots = ObjectRoots::of_record(record);
    let space = roots.space_of(index);
    let hint = fetched
        .items
        .iter()
        .filter_map(|item| item.hint.as_ref())
        .find(|h| h.proves(&record.commitment, index, count))
        .cloned();
    let mut proven_symbols = Vec::with_capacity(fetched.items.len());
    let mut unproven = Vec::new();
    let items = std::mem::take(&mut fetched.items);
    let checked = each(&items, |item| {
        verify_item_symbol(&roots, record.profile.symbol_size, index, item)
    });
    for (item, symbol) in items.into_iter().zip(checked) {
        match symbol {
            Ok(symbol) => proven_symbols.push(symbol),
            // A space opened later is on the chain, not in the record: its
            // symbols are candidates here. One of the committed space that
            // fails its path is dropped.
            Err(_) if item.symbol.esi >= space => unproven.push(item.symbol),
            Err(_) => {}
        }
    }
    if let Some(made) = verify_proven_segment(index, len, &record.profile, &proven_symbols) {
        let made = match made.settled() {
            Ok(bytes) => return Ok(bytes),
            Err(bytes) => bytes,
        };
        let agrees = hint
            .as_ref()
            .map(|h| segment_digest(index, &made) == h.digest);
        if agrees == Some(true) || (agrees.is_none() && whole) {
            return Ok(made);
        }
    }
    let mut candidates: Vec<Symbol> = proven_symbols
        .into_iter()
        .map(VerifiedSymbol::into_symbol)
        .collect();
    candidates.append(&mut unproven);
    candidates.append(&mut fetched.symbols);
    let proven: Vec<[u8; 32]> = fetched
        .roots
        .iter()
        .filter(|(root, path)| verify_segment_root(&record.segments_root, count, index, root, path))
        .map(|(root, _)| *root)
        .collect();
    let accept = |root: &[u8; 32]| proven.contains(root);
    let segment = verify_segment(
        index,
        len,
        &record.profile,
        record.spaces().at(index, count),
        &accept,
        &candidates,
    )
    .ok_or(PipelineError::SegmentMissing(index))?;
    // The segment codes to its root, so its bytes are the committed ones. A
    // digest under the commitment that names others is the uploader's
    // contradiction: neither is served.
    if hint.is_some_and(|h| segment_digest(index, segment.bytes()) != h.digest) {
        return Err(PipelineError::CommitmentMismatch);
    }
    Ok(segment.into_bytes())
}

fn write_out(out: &mut dyn Write, bytes: &[u8]) -> Result<(), PipelineError> {
    out.write_all(bytes).map_err(|e| io_err(&e))
}

/// The content a payload decodes to, written as it decodes and folded into
/// the content id.
struct ContentSink {
    codec: CodecId,
    content_len: u64,
    payload_len: u64,
    payload_seen: u64,
    written: u64,
    hasher: ContentHasher,
    /// Bytes of an incomplete frame header, block header or block body, or
    /// of a whole single-stream payload.
    pending: Vec<u8>,
    /// The frame's block size, once its header is read.
    block: Option<u64>,
    /// The next block's codec and payload length, once its header is read.
    next: Option<(CodecId, usize)>,
    blocks_done: u64,
}

/// Refuse a content length no upload could have had: past the highest object
/// ceiling governance can set and past the object that carries it. A few
/// coded bytes decode to megabytes, so without this bound a small object
/// writes until the reader's disk is full. The ceiling of the day would not
/// do: a view may run with no node, and an object outlives a lowered limit.
const fn check_content_len(content_len: u64, object_len: u64) -> Result<(), PipelineError> {
    let ceiling = crate::limits::MAX_OBJECT_CEILING_BYTES;
    let max = if object_len > ceiling {
        object_len
    } else {
        ceiling
    };
    if content_len > max {
        return Err(PipelineError::Limit(LimitError::ObjectTooLarge {
            len: content_len,
            max,
        }));
    }
    Ok(())
}

/// The most a single-stream payload (not raw, not a frame) may carry: one
/// block of content and the codec's overhead.
const MAX_SINGLE_STREAM_PAYLOAD: u64 = bud_codec::MAX_BLOCK_BYTES * 2;

impl ContentSink {
    const fn new(
        codec: CodecId,
        content_len: u64,
        payload_len: u64,
        hasher: ContentHasher,
    ) -> Self {
        Self {
            codec,
            content_len,
            payload_len,
            payload_seen: 0,
            written: 0,
            hasher,
            pending: Vec::new(),
            block: None,
            next: None,
            blocks_done: 0,
        }
    }

    fn emit(&mut self, out: &mut dyn Write, bytes: &[u8]) -> Result<(), PipelineError> {
        self.written = self.written.saturating_add(bytes.len() as u64);
        if self.written > self.content_len {
            return Err(PipelineError::ContentMismatch);
        }
        self.hasher.update(bytes);
        write_out(out, bytes)
    }

    fn feed(&mut self, mut bytes: &[u8], out: &mut dyn Write) -> Result<(), PipelineError> {
        self.payload_seen = self.payload_seen.saturating_add(bytes.len() as u64);
        if self.payload_seen > self.payload_len {
            return Err(PipelineError::ContentMismatch);
        }
        match self.codec {
            CODEC_RAW => self.emit(out, bytes),
            // The machine plays it from where it lands.
            bud_codec::QRV => write_out(out, bytes),
            bud_codec::BLOCK_FRAME => {
                while !bytes.is_empty() {
                    bytes = self.frame_step(bytes, out)?;
                }
                Ok(())
            }
            _ => {
                if self.payload_len > MAX_SINGLE_STREAM_PAYLOAD {
                    return Err(PipelineError::ContentMismatch);
                }
                self.pending.extend_from_slice(bytes);
                Ok(())
            }
        }
    }

    /// Take what the frame needs next from `bytes`; the rest.
    fn frame_step<'b>(
        &mut self,
        bytes: &'b [u8],
        out: &mut dyn Write,
    ) -> Result<&'b [u8], PipelineError> {
        let bad = || PipelineError::ContentMismatch;
        let want = match (self.block, self.next) {
            (None, _) | (Some(_), None) => 6,
            (Some(_), Some((_, len))) => len,
        };
        let take = want.saturating_sub(self.pending.len()).min(bytes.len());
        self.pending
            .extend_from_slice(bytes.get(..take).ok_or_else(bad)?);
        let rest = bytes.get(take..).ok_or_else(bad)?;
        if self.pending.len() < want {
            return Ok(rest);
        }
        match (self.block, self.next) {
            (None, _) => {
                let h = &self.pending;
                if h.first().copied() != Some(bud_codec::BLOCK_FRAME as u8)
                    || h.get(1).copied() != Some(bud_codec::FRAME_VERSION)
                {
                    return Err(bad());
                }
                let mut size = [0u8; 4];
                size.copy_from_slice(h.get(2..6).ok_or_else(bad)?);
                let block = u64::from(u32::from_le_bytes(size));
                if block == 0 || block > bud_codec::MAX_BLOCK_BYTES || self.content_len == 0 {
                    return Err(bad());
                }
                self.block = Some(block);
            }
            (Some(_), None) => {
                let h = &self.pending;
                let codec = CodecId::from_le_bytes([h[0], h[1]]);
                let len = u32::from_le_bytes([h[2], h[3], h[4], h[5]]);
                if u64::from(len) > MAX_SINGLE_STREAM_PAYLOAD {
                    return Err(bad());
                }
                self.next = Some((codec, usize::try_from(len).map_err(|_| bad())?));
                if len == 0 {
                    // An empty body: decode it now, nothing more will come.
                    self.pending.clear();
                    return self.finish_block(out).map(|()| rest);
                }
            }
            (Some(_), Some(_)) => {
                return self.finish_block(out).map(|()| rest);
            }
        }
        self.pending.clear();
        Ok(rest)
    }

    fn finish_block(&mut self, out: &mut dyn Write) -> Result<(), PipelineError> {
        let block = self.block.ok_or(PipelineError::ContentMismatch)?;
        let (codec, _) = self.next.take().ok_or(PipelineError::ContentMismatch)?;
        let count = self.content_len.div_ceil(block);
        if self.blocks_done >= count {
            return Err(PipelineError::ContentMismatch);
        }
        let len = if self.blocks_done + 1 == count {
            self.content_len - block * (count - 1)
        } else {
            block
        };
        let body = std::mem::take(&mut self.pending);
        let decoded = bud_codec::decode_frame_block(codec, &body, len)
            .map_err(|_| PipelineError::ContentMismatch)?;
        self.blocks_done += 1;
        self.emit(out, &decoded)
    }

    fn finish(mut self, out: &mut dyn Write) -> Result<Sunk, PipelineError> {
        if self.payload_seen != self.payload_len {
            return Err(PipelineError::ContentMismatch);
        }
        if self.codec == bud_codec::QRV {
            return Ok(Sunk::Film(self.content_len, self.hasher));
        }
        match self.codec {
            CODEC_RAW => {}
            bud_codec::BLOCK_FRAME => {
                if !self.pending.is_empty()
                    || self.next.is_some()
                    || self.block.map(|b| self.content_len.div_ceil(b)) != Some(self.blocks_done)
                {
                    return Err(PipelineError::ContentMismatch);
                }
            }
            codec => {
                let payload = std::mem::take(&mut self.pending);
                let decoded = bud_codec::decode(codec, &payload, self.content_len)
                    .map_err(|_| PipelineError::ContentMismatch)?;
                self.emit(out, &decoded)?;
            }
        }
        if self.written != self.content_len {
            return Err(PipelineError::ContentMismatch);
        }
        Ok(Sunk::Content(self.hasher.finish().0))
    }
}

/// What a payload came to.
enum Sunk {
    /// A content of this id.
    Content(ContentId),
    /// A QR video of a content so long, and what folds its id.
    Film(u64, ContentHasher),
}

/// A sealed object's inner frame as it opens: its head, the payload, the
/// zero padding.
struct InnerFrame {
    key: ContentKey,
    object_len: u64,
    head: Vec<u8>,
    sink: Option<ContentSink>,
    payload_left: u64,
    total: u64,
    /// The head and the payload it announces.
    used: u64,
    prefix_content_len: u64,
}

impl InnerFrame {
    fn feed(&mut self, mut plain: &[u8], out: &mut dyn Write) -> Result<(), PipelineError> {
        let bad = || PipelineError::Seal(SealBudError::MalformedInnerFrame);
        self.total = self.total.saturating_add(plain.len() as u64);
        if self.sink.is_none() {
            let take = 32usize.saturating_sub(self.head.len()).min(plain.len());
            self.head
                .extend_from_slice(plain.get(..take).ok_or_else(bad)?);
            let Some((content_len, codec, payload_len, used)) =
                parse_sealed_inner_prefix(&self.head)
            else {
                if self.head.len() >= 32 {
                    return Err(bad());
                }
                return Ok(());
            };
            check_content_len(content_len, self.object_len)?;
            // What the head did not use goes back to the payload.
            let extra = self.head.len() - used;
            plain = plain.get(take - extra..).ok_or_else(bad)?;
            self.prefix_content_len = content_len;
            self.payload_left = payload_len;
            self.used = payload_len.saturating_add(used as u64);
            self.sink = Some(ContentSink::new(
                codec,
                content_len,
                payload_len,
                ContentHasher::Sealed(SealedHasher::new(&self.key)),
            ));
        }
        let n = usize::try_from(self.payload_left.min(plain.len() as u64)).map_err(|_| bad())?;
        if n > 0 {
            if let Some(sink) = self.sink.as_mut() {
                sink.feed(plain.get(..n).ok_or_else(bad)?, out)?;
            }
            self.payload_left -= n as u64;
        }
        if plain.get(n..).unwrap_or_default().iter().any(|b| *b != 0) {
            return Err(bad());
        }
        Ok(())
    }
}

/// The parse of an object's bytes as segments arrive.
struct ObjectParser<'k> {
    record_id: ContentId,
    object_len: u64,
    key: Option<&'k ContentKey>,
    head: Vec<u8>,
    header: Option<Header>,
    payload_seen: u64,
    salt: Vec<u8>,
    chunk: Vec<u8>,
    chunk_index: usize,
    chunk_count: u64,
    inner: Option<InnerFrame>,
    public: Option<ContentSink>,
}

/// The most header bytes read before the header must parse.
const MAX_HEADER_BYTES: usize = 4096;

impl<'k> ObjectParser<'k> {
    const fn new(record: &ObjectRecord, key: Option<&'k ContentKey>) -> Self {
        Self {
            record_id: record.content_id,
            object_len: record.object_len,
            key,
            head: Vec::new(),
            header: None,
            payload_seen: 0,
            salt: Vec::new(),
            chunk: Vec::new(),
            chunk_index: 0,
            chunk_count: 0,
            inner: None,
            public: None,
        }
    }

    fn feed(&mut self, bytes: &[u8], out: &mut dyn Write) -> Result<(), PipelineError> {
        let mut payload = bytes;
        if self.header.is_none() {
            let take = MAX_HEADER_BYTES
                .saturating_sub(self.head.len())
                .min(bytes.len());
            self.head
                .extend_from_slice(bytes.get(..take).unwrap_or_default());
            match Header::decode_prefix(&self.head) {
                Ok((header, used)) => {
                    self.accept_header(&header, used)?;
                    let extra = self.head.len() - used;
                    payload = bytes.get(take - extra..).unwrap_or_default();
                    self.header = Some(header);
                }
                Err(Bof1Error::Truncated(_)) if self.head.len() < MAX_HEADER_BYTES => {
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            }
        }
        self.feed_payload(payload, out)
    }

    /// Check the header against the record and set up the payload's parse.
    fn accept_header(&mut self, h: &Header, used: usize) -> Result<(), PipelineError> {
        if (used as u64).saturating_add(h.payload_len) != self.object_len {
            return Err(PipelineError::CommitmentMismatch);
        }
        if h.content_digest != self.record_id.digest {
            return Err(PipelineError::ContentMismatch);
        }
        match self.record_id.kind {
            ContentIdKind::Sealed => {
                if !h.is_sealed() || h.codec != CODEC_RAW || h.content_len != 0 {
                    return Err(PipelineError::ContentMismatch);
                }
                if self.key.is_none() {
                    return Err(PipelineError::Seal(SealBudError::DecryptFailed));
                }
                let body = h.payload_len.saturating_sub(SEAL_SALT_LEN as u64);
                self.chunk_count = body.div_ceil((SEAL_CHUNK_LEN + SEAL_AUTH_TAG_LEN) as u64);
                if h.payload_len <= SEAL_SALT_LEN as u64 || self.chunk_count == 0 {
                    return Err(PipelineError::Seal(SealBudError::TruncatedPayload));
                }
            }
            ContentIdKind::Public => {
                if h.is_sealed() || h.content_len != self.record_id.len {
                    return Err(PipelineError::ContentMismatch);
                }
                check_content_len(h.content_len, self.object_len)?;
                self.public = Some(ContentSink::new(
                    h.codec,
                    h.content_len,
                    h.payload_len,
                    ContentHasher::Public(PublicHasher::new(), None),
                ));
            }
        }
        Ok(())
    }

    fn feed_payload(&mut self, mut bytes: &[u8], out: &mut dyn Write) -> Result<(), PipelineError> {
        let header = self.header.as_ref().ok_or(PipelineError::ContentMismatch)?;
        self.payload_seen = self.payload_seen.saturating_add(bytes.len() as u64);
        if self.payload_seen > header.payload_len {
            return Err(PipelineError::CommitmentMismatch);
        }
        if let Some(sink) = self.public.as_mut() {
            return sink.feed(bytes, out);
        }
        let digest = header.content_digest;
        let key = self
            .key
            .ok_or(PipelineError::Seal(SealBudError::DecryptFailed))?;
        if self.salt.len() < SEAL_SALT_LEN {
            let take = (SEAL_SALT_LEN - self.salt.len()).min(bytes.len());
            self.salt
                .extend_from_slice(bytes.get(..take).unwrap_or_default());
            bytes = bytes.get(take..).unwrap_or_default();
            if self.salt.len() == SEAL_SALT_LEN {
                let salt = self.salt_array()?;
                self.inner = Some(InnerFrame {
                    key: sealed_id_key(key, &salt),
                    object_len: self.object_len,
                    head: Vec::new(),
                    sink: None,
                    payload_left: 0,
                    total: 0,
                    used: 0,
                    prefix_content_len: 0,
                });
            }
        }
        let stride = SEAL_CHUNK_LEN + SEAL_AUTH_TAG_LEN;
        while !bytes.is_empty() {
            let take = (stride - self.chunk.len()).min(bytes.len());
            self.chunk
                .extend_from_slice(bytes.get(..take).unwrap_or_default());
            bytes = bytes.get(take..).unwrap_or_default();
            let last = self.chunk_index as u64 + 1 == self.chunk_count;
            if self.chunk.len() == stride && !last {
                self.open_chunk(key, &digest, false, out)?;
            }
        }
        Ok(())
    }

    fn salt_array(&self) -> Result<[u8; SEAL_SALT_LEN], PipelineError> {
        let mut salt = [0u8; SEAL_SALT_LEN];
        salt.copy_from_slice(
            self.salt
                .get(..SEAL_SALT_LEN)
                .ok_or(PipelineError::Seal(SealBudError::TruncatedPayload))?,
        );
        Ok(salt)
    }

    fn open_chunk(
        &mut self,
        key: &ContentKey,
        digest: &[u8; 32],
        last: bool,
        out: &mut dyn Write,
    ) -> Result<(), PipelineError> {
        let salt = self.salt_array()?;
        let mut plain = open_sealed_chunk(key, &salt, digest, self.chunk_index, last, &self.chunk)?;
        self.chunk.clear();
        self.chunk_index += 1;
        let fed = match self.inner.as_mut() {
            Some(inner) => inner.feed(&plain, out),
            None => Err(PipelineError::Seal(SealBudError::TruncatedPayload)),
        };
        plain.zeroize();
        fed
    }

    fn finish(mut self, out: &mut dyn Write) -> Result<Seen, PipelineError> {
        let header = self.header.ok_or(PipelineError::ContentMismatch)?;
        if self.payload_seen != header.payload_len {
            return Err(PipelineError::CommitmentMismatch);
        }
        if let Some(sink) = self.public.take() {
            return match sink.finish(out)? {
                Sunk::Content(id) if id == self.record_id => Ok(Seen::Content(id.len)),
                Sunk::Content(_) => Err(PipelineError::ContentMismatch),
                Sunk::Film(content_len, hasher) => Ok(Seen::Film(Box::new(HeldFilm {
                    content_len,
                    digest: self.record_id.digest,
                    hasher,
                }))),
            };
        }
        let key = self
            .key
            .ok_or(PipelineError::Seal(SealBudError::DecryptFailed))?;
        if self.chunk_index as u64 + 1 != self.chunk_count || self.chunk.len() <= SEAL_AUTH_TAG_LEN
        {
            return Err(PipelineError::Seal(SealBudError::TruncatedPayload));
        }
        self.open_chunk(key, &header.content_digest, true, out)?;
        let inner = self
            .inner
            .take()
            .ok_or(PipelineError::Seal(SealBudError::TruncatedPayload))?;
        let malformed = PipelineError::Seal(SealBudError::MalformedInnerFrame);
        if !Padding::of(header.flags).accepts(inner.used, inner.total) || inner.payload_left != 0 {
            return Err(malformed);
        }
        let sink = inner.sink.ok_or(malformed)?;
        match sink.finish(out)? {
            Sunk::Content(id)
                if id.digest == header.content_digest && id.len == inner.prefix_content_len =>
            {
                Ok(Seen::Content(id.len))
            }
            Sunk::Content(_) => Err(PipelineError::Seal(SealBudError::ContentIdMismatch)),
            Sunk::Film(content_len, hasher) => Ok(Seen::Film(Box::new(HeldFilm {
                content_len,
                digest: header.content_digest,
                hasher,
            }))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::pipeline::{prepare_public_upload, prepare_sealed_upload, test_space};
    use super::*;

    /// 1 MiB segments: framed content spans a handful of them.
    const MIB_SEGMENTS: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 1024,
        fps: 10,
        k_max: 1024,
    };

    /// 2 KiB segments: a sealed chunk spans many of them.
    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 64,
        fps: 10,
        k_max: 32,
    };

    fn noise(n: usize, seed: u32) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x & 0xff) as u8
            })
            .collect()
    }

    fn text(n: usize) -> Vec<u8> {
        b"Budlum streams an object one segment at a time. 0123456789\n"
            .iter()
            .copied()
            .cycle()
            .take(n)
            .collect()
    }

    fn spool_dir() -> PathBuf {
        std::env::temp_dir()
    }

    fn key() -> ContentKey {
        ContentKey([0x42; 32])
    }

    /// The streamed object is the in-memory object, symbol for symbol, and
    /// views back to the content.
    fn round_trip(content: &[u8], sealed: bool, profile: &Profile) {
        let limits = BudLimits::default();
        let sps = test_space(profile);
        let salt = [0x17; SEAL_SALT_LEN];
        let k = key();
        let stream = if sealed {
            StreamUpload::sealed(&content, &k, salt, profile, &limits, sps, &spool_dir())
        } else {
            StreamUpload::public(&content, profile, &limits, sps, &spool_dir())
        }
        .unwrap();
        let (record, roots) = stream.record().unwrap();
        let memory = if sealed {
            prepare_sealed_upload(content, &k, salt, profile, &limits, sps)
        } else {
            prepare_public_upload(content, profile, &limits, sps)
        }
        .unwrap();
        assert_eq!(record, memory.record);
        assert_eq!(roots, memory.segment_roots);
        let mut seen = 0usize;
        stream
            .for_each_segment(|index, symbols, root| {
                let i = usize::try_from(index).unwrap();
                assert_eq!(symbols, memory.segments[i].as_slice());
                assert_eq!(root, &memory.segment_roots[i]);
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, memory.segments.len());

        // The view takes the first symbols of each segment and the path
        // its holder would send.
        let mut out = Vec::new();
        let len = view_stream(&record, sealed.then_some(&k), &mut out, |index| {
            let i = usize::try_from(index).unwrap();
            Ok(SegmentFetch {
                items: Vec::new(),
                symbols: memory.segments[i]
                    .iter()
                    .take(profile.k_max as usize + 8)
                    .cloned()
                    .collect(),
                roots: vec![(memory.segment_roots[i], memory.segment_path(index).unwrap())],
            })
        })
        .unwrap();
        assert_eq!(len, content.len() as u64);
        assert!(out == content, "the view returns the content");
    }

    fn header_of(stream: &StreamUpload<'_>) -> (u8, u64) {
        (stream.header.flags.bits(), stream.header.payload_len)
    }

    #[test]
    fn padding_is_on_unless_the_owner_turns_it_off() {
        let content = noise(70_000, 11);
        let limits = BudLimits::default();
        let sps = test_space(&SMALL);
        let salt = [0x17; SEAL_SALT_LEN];
        let source = content.as_slice();
        let make = || {
            StreamUpload::sealed(&source, &key(), salt, &SMALL, &limits, sps, &spool_dir()).unwrap()
        };
        let default = make();
        let used = default.frame_used();
        let (flags, len) = header_of(&default);
        assert_eq!(flags, Flags::SEALED);
        assert_eq!(len, sealed_payload_len(padme_padded_len(used)));
        assert!(padme_padded_len(used) > used, "this length is rounded");
        let bare = make().padded(Padding::None).unwrap();
        assert_eq!(
            header_of(&bare),
            (Flags::SEALED | Flags::UNPADDED, sealed_payload_len(used))
        );
        let public = StreamUpload::public(&source, &SMALL, &limits, sps, &spool_dir())
            .unwrap()
            .padded(Padding::None)
            .unwrap();
        assert_eq!(header_of(&public).0, 0, "public content has nothing to pad");
        assert_ne!(Padding::None.salt(salt), Padding::Padme.salt(salt));
        assert_eq!(Padding::Padme.salt(salt), salt);
    }

    #[test]
    fn an_unpadded_sealed_object_streams_and_views_like_a_padded_one() {
        let limits = BudLimits::default();
        let sps = test_space(&SMALL);
        let salt = [0x19; SEAL_SALT_LEN];
        for len in [1usize, 40, 5_000, SEAL_CHUNK_LEN - 6, SEAL_CHUNK_LEN + 1] {
            let content = noise(len, 3);
            let source = content.as_slice();
            let stream =
                StreamUpload::sealed(&source, &key(), salt, &SMALL, &limits, sps, &spool_dir())
                    .unwrap()
                    .padded(Padding::None)
                    .unwrap();
            let (record, _) = stream.record().unwrap();
            let object =
                super::super::seal::seal_object_as(&content, &key(), salt, Padding::None).unwrap();
            let memory =
                super::super::pipeline::prepare_sealed_object(&object, &SMALL, sps).unwrap();
            assert_eq!(record, memory.record, "{len}: one object either way");
            let mut out = Vec::new();
            view_stream(&record, Some(&key()), &mut out, |index| {
                let i = usize::try_from(index).unwrap();
                Ok(SegmentFetch {
                    items: Vec::new(),
                    symbols: memory.segments[i].clone(),
                    roots: vec![(memory.segment_roots[i], memory.segment_path(index).unwrap())],
                })
            })
            .unwrap();
            assert!(out == content, "{len}");
        }
    }

    /// A holder's answer for `index`: the symbols `esis` with their proofs
    /// and `hint` on the first.
    fn proven_fetch(
        up: &super::super::pipeline::PreparedUpload,
        index: u64,
        esis: std::ops::Range<u32>,
        hint: Option<SegmentHint>,
    ) -> SegmentFetch {
        let path = up.segment_path(index).unwrap();
        let share = super::super::client::Share {
            mobile: false,
            segment: index,
            first_esi: esis.start,
            symbols: esis.end - esis.start,
            holder: [1; 32],
        };
        let symbols = &up.segments[usize::try_from(index).unwrap()];
        let items = super::super::client::cut_share(symbols, &path, hint.as_ref(), &share)
            .unwrap()
            .into_iter()
            .flatten()
            .collect();
        SegmentFetch {
            symbols: Vec::new(),
            items,
            roots: vec![(up.segment_roots[usize::try_from(index).unwrap()], path)],
        }
    }

    fn spaces_coded() -> u64 {
        super::super::fountain::verify::SPACES_CODED.with(std::cell::Cell::get)
    }

    /// The source symbols of segment `index` of `up`.
    fn source_count(up: &super::super::pipeline::PreparedUpload, index: u64) -> u32 {
        let seg = Segmentation::new(up.record.object_len, &up.record.profile).unwrap();
        u32::try_from(seg.source_symbols(index).unwrap()).unwrap()
    }

    #[test]
    fn a_view_from_proven_source_symbols_never_codes_the_space_again() {
        let content = noise(5_000, 21);
        let up = prepare_public_upload(&content, &SMALL, &BudLimits::default(), test_space(&SMALL))
            .unwrap();
        let hints = up.segment_hints();
        assert_eq!(hints.len(), up.segments.len());
        let before = spaces_coded();
        let mut out = Vec::new();
        view_stream(&up.record, None, &mut out, |i| {
            Ok(proven_fetch(&up, i, 0..source_count(&up, i), None))
        })
        .unwrap();
        assert!(out == content);
        // A reader that hands bytes out as they come settles each segment
        // alone: from its source, or from repair symbols and a hint.
        for hinted in [false, true] {
            let mut reader = VerifiedObjectReader::new(up.record.clone(), |i| {
                let k = source_count(&up, i);
                Ok(if hinted {
                    proven_fetch(&up, i, 1..k + 4, Some(hints[i as usize].clone()))
                } else {
                    proven_fetch(&up, i, 0..k, None)
                })
            })
            .unwrap();
            let mut object = Vec::new();
            reader.read_to_end(&mut object).unwrap();
            assert_eq!(object.len() as u64, up.record.object_len);
        }
        assert_eq!(spaces_coded(), before, "no segment was coded again");
    }

    #[test]
    fn a_forged_symbol_never_passes_its_path() {
        let content = noise(3_000, 22);
        let up = prepare_public_upload(&content, &SMALL, &BudLimits::default(), test_space(&SMALL))
            .unwrap();
        let view = |spare: u32| {
            let mut out = Vec::new();
            view_stream(&up.record, None, &mut out, |i| {
                let mut fetched = proven_fetch(&up, i, 0..source_count(&up, i) + spare, None);
                fetched.items[0].symbol.data[0] ^= 1;
                Ok(fetched)
            })
            .map(|_| out)
        };
        assert!(view(0).is_err(), "a source symbol is missing");
        assert!(view(4).unwrap() == content, "the honest symbols suffice");
    }

    #[test]
    fn a_wrong_digest_hint_falls_back_to_the_full_check() {
        let content = noise(3_000, 23);
        let up = prepare_public_upload(&content, &SMALL, &BudLimits::default(), test_space(&SMALL))
            .unwrap();
        let mut hint = up.segment_hints()[0].clone();
        hint.digest[0] ^= 1;
        let before = spaces_coded();
        let mut reader = VerifiedObjectReader::new(up.record.clone(), |i| {
            Ok(proven_fetch(
                &up,
                i,
                1..source_count(&up, i) + 4,
                Some(hint.clone()),
            ))
        })
        .unwrap();
        let mut object = Vec::new();
        reader.read_to_end(&mut object).unwrap();
        assert_eq!(object.len() as u64, up.record.object_len);
        assert_eq!(
            spaces_coded() - before,
            up.segments.len() as u64,
            "each segment was held to its root"
        );
    }

    #[test]
    fn an_inconsistent_commitment_is_reported_and_not_served() {
        // The record commits to the symbols of one content and to the bytes
        // of another.
        let limits = BudLimits::default();
        let one =
            prepare_public_upload(&noise(3_000, 24), &SMALL, &limits, test_space(&SMALL)).unwrap();
        let other =
            prepare_public_upload(&noise(3_000, 25), &SMALL, &limits, test_space(&SMALL)).unwrap();
        let mut torn = one.clone();
        torn.record.commitment = other.record.commitment;
        let hints = other.segment_hints();
        for esis in [0, 1] {
            let fetch = |i: u64| {
                let k = source_count(&torn, i);
                Ok(proven_fetch(
                    &torn,
                    i,
                    esis..k + 4 * esis,
                    Some(hints[i as usize].clone()),
                ))
            };
            let mut out = Vec::new();
            assert_eq!(
                view_stream(&torn.record, None, &mut out, fetch),
                Err(PipelineError::CommitmentMismatch)
            );
        }
        let mut reader = VerifiedObjectReader::new(torn.record.clone(), |i| {
            let k = source_count(&torn, i);
            Ok(proven_fetch(
                &torn,
                i,
                1..k + 4,
                Some(hints[i as usize].clone()),
            ))
        })
        .unwrap();
        let mut served = Vec::new();
        assert!(reader.read_to_end(&mut served).is_err());
        assert!(served.is_empty(), "not one byte was handed out");
    }

    #[test]
    fn the_verified_reader_hands_out_only_proven_segments() {
        let content = noise(5_000, 7);
        let up = prepare_public_upload(&content, &SMALL, &BudLimits::default(), test_space(&SMALL))
            .unwrap();
        assert!(up.segments.len() >= 3);
        let fetch = |flip: bool| {
            let up = up.clone();
            move |index: u64| {
                let i = usize::try_from(index).unwrap();
                let mut symbols = up.segments[i].clone();
                if flip && index == 1 {
                    for s in &mut symbols {
                        s.data[0] ^= 1;
                    }
                }
                Ok(SegmentFetch {
                    items: Vec::new(),
                    symbols,
                    roots: vec![(up.segment_roots[i], up.segment_path(index).unwrap())],
                })
            }
        };
        let mut reader = VerifiedObjectReader::new(up.record.clone(), fetch(false)).unwrap();
        let header = reader.header().unwrap();
        let mut object = Vec::new();
        reader.read_to_end(&mut object).unwrap();
        assert_eq!(object.len() as u64, up.record.object_len);
        assert_eq!(
            super::super::segment::commit_object(&object, &SMALL).unwrap(),
            up.record.commitment
        );
        assert_eq!(Header::decode_prefix(&object).unwrap().0, header);
        assert!(
            reader.header().is_err(),
            "the header is read only at the start"
        );

        // A segment no proven root accepts stops the reader: nothing past
        // the last proven segment is handed out.
        let mut bad = VerifiedObjectReader::new(up.record.clone(), fetch(true)).unwrap();
        let mut got = Vec::new();
        assert!(bad.read_to_end(&mut got).is_err());
        assert_eq!(got.as_slice(), &object[..got.len()]);
        assert!(got.len() <= SMALL.segment_bytes() as usize);
    }

    #[test]
    fn a_sealed_raw_object_streams_to_the_in_memory_object_and_back() {
        round_trip(&noise(300_000, 1), true, &SMALL);
    }

    #[test]
    fn a_public_coded_object_streams_to_the_in_memory_object_and_back() {
        round_trip(&text(200_000), false, &SMALL);
    }

    #[test]
    fn framed_content_above_one_block_streams_sealed_and_public() {
        let content = text(usize::try_from(bud_codec::MAX_BLOCK_BYTES).unwrap() + 4097);
        round_trip(&content, true, &MIB_SEGMENTS);
        round_trip(&content, false, &MIB_SEGMENTS);
    }

    #[test]
    fn noise_above_one_block_gives_up_the_frame_for_raw() {
        let content = noise(usize::try_from(bud_codec::MAX_BLOCK_BYTES).unwrap() + 1, 9);
        round_trip(&content, true, &MIB_SEGMENTS);
    }

    #[test]
    fn a_wrong_root_a_wrong_key_and_a_changed_source_are_refused() {
        let content = noise(50_000, 3);
        let limits = BudLimits::default();
        let sps = test_space(&SMALL);
        let k = key();
        let slice = content.as_slice();
        let stream = StreamUpload::sealed(
            &slice,
            &k,
            [5; SEAL_SALT_LEN],
            &SMALL,
            &limits,
            sps,
            &spool_dir(),
        )
        .unwrap();
        let (record, roots) = stream.record().unwrap();
        let memory =
            prepare_sealed_upload(&content, &k, [5; SEAL_SALT_LEN], &SMALL, &limits, sps).unwrap();
        let (roots, memory) = (&roots, &memory);
        let fetch = |bad_root: bool| {
            move |index: u64| {
                let i = usize::try_from(index).unwrap();
                let mut root = roots[i];
                if bad_root {
                    root[0] ^= 1;
                }
                Ok(SegmentFetch {
                    items: Vec::new(),
                    symbols: memory.segments[i].clone(),
                    roots: vec![(root, memory.segment_path(index).unwrap())],
                })
            }
        };
        let mut sink = Vec::new();
        assert_eq!(
            view_stream(&record, Some(&k), &mut sink, fetch(true)),
            Err(PipelineError::SegmentMissing(0))
        );
        let wrong = ContentKey([0x43; 32]);
        assert!(view_stream(&record, Some(&wrong), &mut Vec::new(), fetch(false)).is_err());
        assert!(view_stream(&record, None, &mut Vec::new(), fetch(false)).is_err());

        // A source that changes between the passes is caught.
        let changed = RefCell::new(content.clone());
        struct Flipping<'c>(&'c RefCell<Vec<u8>>);
        impl Reopen for Flipping<'_> {
            fn content_len(&self) -> u64 {
                self.0.borrow().len() as u64
            }
            fn reopen(&self) -> io::Result<Box<dyn Read + '_>> {
                let now = self.0.borrow().clone();
                self.0.borrow_mut()[0] ^= 1;
                Ok(Box::new(io::Cursor::new(now)))
            }
        }
        let source = Flipping(&changed);
        let stream = StreamUpload::sealed(
            &source,
            &k,
            [5; SEAL_SALT_LEN],
            &SMALL,
            &limits,
            sps,
            &spool_dir(),
        )
        .unwrap();
        assert!(stream.record().is_err());
    }

    /// A block of zeros codes to a few bytes, so an object of some megabytes
    /// can name petabytes of content, and a sealed one names its length only
    /// inside. The view wrote until the disk was full. It writes nothing now
    /// for a length no upload could have had.
    #[test]
    fn a_view_refuses_a_content_length_past_the_ceiling_before_it_writes() {
        let ceiling = crate::limits::MAX_OBJECT_CEILING_BYTES;
        // The highest object limit governance can set still views.
        let params = super::super::params::BudParams::TESTNET;
        let key_name = "bud.limits.max_object_bytes";
        params.with_update(key_name, &ceiling.to_string()).unwrap();
        assert!(params
            .with_update(key_name, &(ceiling + 1).to_string())
            .is_err());
        let zeros = vec![0u8; usize::try_from(bud_codec::MAX_BLOCK_BYTES).unwrap()];
        let coded = bud_codec::select(&zeros);
        let mut payload = vec![bud_codec::BLOCK_FRAME as u8, bud_codec::FRAME_VERSION];
        payload.extend_from_slice(&(zeros.len() as u32).to_le_bytes());
        payload.extend_from_slice(&coded.codec.to_le_bytes());
        payload.extend_from_slice(&(coded.payload.len() as u32).to_le_bytes());
        payload.extend_from_slice(&coded.payload);

        // The object somebody makes by hand around that payload, as sealed
        // under the reader's key or as public.
        let k = key();
        let salt = [0x21; SEAL_SALT_LEN];
        let digest = [0x33; 32];
        let view = |content_len: u64, sealed: bool| {
            let mut body = payload.clone();
            if sealed {
                let mut inner =
                    sealed_inner_prefix(content_len, bud_codec::BLOCK_FRAME, body.len() as u64);
                inner.append(&mut body);
                let bucket = padme_padded_len(inner.len() as u64);
                inner.resize(usize::try_from(bucket).unwrap(), 0);
                body = salt.to_vec();
                let mut sealer = ChunkSealer::new(&k, &salt, &digest, bucket).unwrap();
                for chunk in inner.chunks(SEAL_CHUNK_LEN) {
                    body.extend(sealer.seal_next(chunk).unwrap());
                }
            }
            let header = Header {
                flags: Flags::from_byte(if sealed { Flags::SEALED } else { 0 }).unwrap(),
                profile: Profile::P0.id,
                codec: if sealed {
                    CODEC_RAW
                } else {
                    bud_codec::BLOCK_FRAME
                },
                dictionary: 0,
                base: None,
                content_len: if sealed { 0 } else { content_len },
                content_digest: digest,
                payload_len: body.len() as u64,
                prev_object: None,
                context_manifest: None,
            };
            let mut object = header.encode_prefix();
            object.extend_from_slice(&body);
            let record = ObjectRecord {
                content_id: ContentId {
                    kind: if sealed {
                        ContentIdKind::Sealed
                    } else {
                        ContentIdKind::Public
                    },
                    digest,
                    len: header.content_len,
                },
                object_len: object.len() as u64,
                commitment: super::super::segment::commit_object(&object, &SMALL).unwrap(),
                profile: SMALL,
                codec: header.codec,
                symbols_per_segment: test_space(&SMALL),
                segments_root: [0; 32],
                reference: ReferenceFields::default(),
                class: crate::placement::Durability::Kale,
                placement_rule: 1,
                tail_symbols: 0,
            };
            let mut out = Vec::new();
            let err = view_object_reader(
                &record,
                sealed.then_some(&k),
                &mut object.as_slice(),
                &mut out,
            )
            .expect_err("no content has that digest");
            (matches!(err, PipelineError::Limit(_)), out.len())
        };
        for sealed in [true, false] {
            assert_eq!(view(ceiling + 1, sealed), (true, 0), "sealed: {sealed}");
            assert_eq!(view(u64::MAX >> 1, sealed), (true, 0), "sealed: {sealed}");
            // The ceiling itself is a length an upload can have.
            assert_eq!(view(ceiling, sealed), (false, zeros.len()));
        }
    }
}
