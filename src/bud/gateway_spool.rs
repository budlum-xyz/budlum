//! The gateway's spool: content of any length waits on disk, never in
//! memory.
//!
//! An upload session above the free allowance writes what it receives to a
//! file in the node's data directory. Once the last byte is in, a
//! [`SpoolJob`] codes that file away from the chain actor with one segment
//! in memory, and content longer than one object becomes parts and maps.
//! What the delivery queue keeps of each object is a [`StoredObject`]: its
//! record, its roots and where its bytes lie. The symbols are coded again,
//! one segment at a time, when their holders are known; coding gives the
//! same symbols every time, so nothing else has to be stored.
//!
//! Each queued object has a manifest beside its bytes, so a node that
//! restarts goes on delivering.

use super::bof1::{Header, CODEC_RAW};
use super::client::{Cutter, Share};
use super::composite::{
    map_over, needs_parts, part_ranges, part_span, CompositeShape, MapChild, MAP_FANOUT,
};
use super::content_id::{ContentId, ContentIdKind, PublicHasher};
use super::custody::{prove_segment_root, segments_root};
use super::delivery::{Push, UploadKey};
use super::fountain::{SegmentEncoder, Symbol};
use super::limits::{BudLimits, Profile};
use super::pipeline::{
    code_committed, prepare_public_map, ObjectRecord, PreparedUpload, SpacePlan,
};
use super::registry::{Address, ObjectKey};
use super::seal::{MIN_SEALED_BUCKET_BYTES, SEAL_AUTH_TAG_LEN, SEAL_SALT_LEN};
use super::segment::{SegmentHint, SegmentStreamCommitter, Segmentation};
use super::stream::{FileRange, Reopen, StreamUpload};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Content bytes a gateway spools unless its operator says otherwise.
const DEFAULT_SPOOL_MAX_BYTES: u64 = 64 << 30;

/// What the operator of a gateway sets (`[gateway]`). None of it is
/// consensus: a gateway that takes less is not wrong, only smaller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaySettings {
    /// Where content waits. Without it the gateway takes small objects only.
    pub spool_dir: Option<PathBuf>,
    /// The most content bytes that wait at once. Coding compressible content
    /// may briefly hold it twice.
    pub spool_max_bytes: u64,
    /// Open upload sessions.
    pub sessions: u32,
    /// Open upload sessions of one account.
    pub sessions_per_account: u32,
    /// Bytes one account may upload in a day; no bound unless set.
    pub daily_bytes_per_account: Option<u64>,
}

impl GatewaySettings {
    /// The settings of a gateway whose operator set nothing.
    pub const DEFAULT: Self = Self {
        spool_dir: None,
        spool_max_bytes: DEFAULT_SPOOL_MAX_BYTES,
        sessions: 64,
        sessions_per_account: 4,
        daily_bytes_per_account: None,
    };
}

impl Default for GatewaySettings {
    fn default() -> Self {
        Self::DEFAULT
    }
}

fn fresh_name(kind: &str) -> String {
    let random = super::pipeline::fresh_sealed_salt();
    format!(
        "{kind}-{}",
        hex::encode(random.get(..12).unwrap_or_default())
    )
}

fn create(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// The content of one session while it arrives.
#[derive(Debug)]
pub struct SpoolFile {
    /// Its name in the spool directory.
    pub name: String,
    file: std::fs::File,
}

impl SpoolFile {
    /// An empty file in `dir`.
    ///
    /// # Errors
    ///
    /// The file system's error.
    pub fn create(dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let name = fresh_name("content");
        let file = create(&dir.join(&name))?;
        Ok(Self { name, file })
    }

    /// Write `bytes` at `offset`.
    ///
    /// # Errors
    ///
    /// The file system's error.
    pub fn write_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.file.seek(io::SeekFrom::Start(offset))?;
        self.file.write_all(bytes)
    }
}

/// A coded object whose bytes wait on disk.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredObject {
    /// Its record.
    pub record: ObjectRecord,
    /// The root of every segment, in segment order.
    pub roots: Vec<[u8; 32]>,
    digests: Vec<[u8; 32]>,
    /// The object's first bytes; the rest is in the file.
    head: Vec<u8>,
    /// The file's name in the spool directory. Parts of one content share it.
    pub file: String,
    offset: u64,
    len: u64,
}

impl StoredObject {
    /// Keep a coded object's bytes in a new file of `dir`: the object is its
    /// source symbols, one after the other.
    ///
    /// # Errors
    ///
    /// Symbols that are not the record's, or the file system's error.
    pub fn keep(dir: &Path, upload: &PreparedUpload) -> io::Result<Self> {
        let record = &upload.record;
        let bad = || io::Error::from(io::ErrorKind::InvalidData);
        let seg = Segmentation::new(record.object_len, &record.profile).ok_or_else(bad)?;
        let mut committer =
            SegmentStreamCommitter::new(record.object_len, &record.profile).ok_or_else(bad)?;
        std::fs::create_dir_all(dir)?;
        let name = fresh_name("object");
        let mut file = io::BufWriter::new(create(&dir.join(&name))?);
        for (index, symbols) in (0u64..).zip(&upload.segments) {
            let mut left = seg
                .len(index)
                .and_then(|l| usize::try_from(l).ok())
                .ok_or_else(bad)?;
            for symbol in symbols {
                let take = left.min(symbol.data.len());
                let bytes = symbol.data.get(..take).ok_or_else(bad)?;
                committer.push(bytes).map_err(|_| bad())?;
                file.write_all(bytes)?;
                left -= take;
                if left == 0 {
                    break;
                }
            }
        }
        file.flush()?;
        let (commitment, digests) = committer.finish_with_digests().map_err(|_| bad())?;
        if commitment != record.commitment {
            return Err(bad());
        }
        Ok(Self {
            record: record.clone(),
            roots: upload.segment_roots.clone(),
            digests,
            head: Vec::new(),
            file: name,
            offset: 0,
            len: record.object_len,
        })
    }

    /// Keep an object coded in passes in a new file of `dir`: its record and
    /// its bytes.
    ///
    /// # Errors
    ///
    /// The coder's error, or the file system's.
    pub fn of_stream(dir: &Path, upload: StreamUpload<'_>) -> Result<Self, String> {
        let (record, roots) = upload.record().map_err(|e| format!("{e:?}"))?;
        let digests = upload.segment_digests();
        let file = fresh_name("object");
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let (head, spooled, len) = upload
            .into_stored(&dir.join(&file))
            .map_err(|e| e.to_string())?;
        if !spooled {
            return Err("the object left no file of its own".into());
        }
        Ok(Self {
            record,
            roots,
            digests,
            head,
            file,
            offset: 0,
            len,
        })
    }

    /// Segments of the object.
    #[must_use]
    pub const fn segments(&self) -> usize {
        self.roots.len()
    }

    /// Bytes the object keeps on disk.
    #[must_use]
    pub const fn stored_bytes(&self) -> u64 {
        self.len
    }

    /// Whether the file still holds the object's bytes.
    pub(super) fn is_whole(&self, dir: &Path) -> bool {
        let end = self.offset.checked_add(self.len);
        let object_len = (self.head.len() as u64).checked_add(self.len);
        is_plain_name(&self.file)
            && self.roots.len() == self.digests.len()
            && object_len == Some(self.record.object_len)
            && std::fs::metadata(dir.join(&self.file))
                .is_ok_and(|m| end.is_some_and(|e| e <= m.len()))
    }

    /// The bytes of segment `index`.
    fn read_segment(&self, dir: &Path, index: u64) -> Result<Vec<u8>, String> {
        let seg = Segmentation::new(self.record.object_len, &self.record.profile)
            .ok_or("no segmentation holds this length")?;
        let (start, len) = seg
            .offset(index)
            .zip(seg.len(index))
            .ok_or("no such segment")?;
        let end = start.checked_add(len).ok_or("no such segment")?;
        let head = self.head.len() as u64;
        let mut out = Vec::with_capacity(usize::try_from(len).map_err(|e| e.to_string())?);
        if start < head {
            let from = usize::try_from(start).map_err(|e| e.to_string())?;
            let to = usize::try_from(end.min(head)).map_err(|e| e.to_string())?;
            out.extend_from_slice(self.head.get(from..to).ok_or("no such segment")?);
        }
        if end > head {
            let mut file = std::fs::File::open(dir.join(&self.file)).map_err(|e| e.to_string())?;
            let from = start.saturating_sub(head);
            file.seek(io::SeekFrom::Start(self.offset.saturating_add(from)))
                .map_err(|e| e.to_string())?;
            file.take(end - head.max(start))
                .read_to_end(&mut out)
                .map_err(|e| e.to_string())?;
        }
        if out.len() as u64 == len {
            Ok(out)
        } else {
            Err(String::from("the spooled object is short"))
        }
    }

    /// Code segment `index` again. What comes back leads to the root the
    /// record commits to, or nothing does.
    fn code_segment(&self, dir: &Path, index: u64) -> Result<Vec<Symbol>, String> {
        let bytes = self.read_segment(dir, index)?;
        let plan = SpacePlan::from(&self.record);
        let coded = SegmentEncoder::new(index, &bytes, &self.record.profile)
            .map_err(|e| format!("{e:?}"))
            .and_then(|enc| code_committed(&enc, &plan).map_err(|e| format!("{e:?}")));
        let (symbols, root) = coded?;
        let named = usize::try_from(index).ok().and_then(|i| self.roots.get(i));
        if named == Some(&root) {
            Ok(symbols)
        } else {
            Err(String::from("the spooled object changed on disk"))
        }
    }
}

fn is_plain_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// What the queue remembers of a stored object across a restart.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    /// The object.
    pub object: StoredObject,
    /// The account that uploaded it.
    pub account: Address,
    /// When it was queued, in Unix seconds.
    pub queued_at: u64,
    /// The ticket its session runs on.
    #[serde(default)]
    pub ticket: Option<[u8; 32]>,
}

/// Two accounts may upload the same content, and each registers its own.
fn manifest_name((key, account): &UploadKey) -> String {
    format!("{}-{}.json", hex::encode(key), hex::encode(account))
}

impl Manifest {
    /// Write it beside the object.
    ///
    /// # Errors
    ///
    /// The file system's error.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let path = dir.join(manifest_name(&(
            self.object.record.commitment,
            self.account,
        )));
        let staged = path.with_extension("new");
        std::fs::write(&staged, serde_json::to_vec(self)?)?;
        std::fs::rename(staged, path)
    }

    /// The manifests in `dir` whose objects are whole.
    #[must_use]
    pub fn load_all(dir: &Path) -> Vec<Self> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| std::fs::read(e.path()).ok())
            .filter_map(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
            .filter(|m| m.object.is_whole(dir))
            .collect()
    }
}

/// Remove every file of `dir` that `keep` does not name and that is not the
/// manifest of one of `objects`. Only names the spool gives are touched.
pub fn sweep<'a>(
    dir: &Path,
    keep: impl Iterator<Item = &'a str>,
    objects: impl Iterator<Item = UploadKey>,
) {
    let mut named: std::collections::BTreeSet<String> = keep.map(String::from).collect();
    named.extend(objects.map(|k| manifest_name(&k)));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let ours = ["content-", "object-", "bud-spool-"]
            .iter()
            .any(|p| name.starts_with(p))
            || std::path::Path::new(&name)
                .extension()
                .is_some_and(|x| x == "json" || x == "new");
        if ours && !named.contains(&name) {
            if let Err(e) = std::fs::remove_file(entry.path()) {
                tracing::warn!("a spooled file stays: {e}");
            }
        }
    }
}

/// Where a coded object stands in its content.
///
/// Convenience: what a `SpoolJob` leaves, which `src/bud/rpc.rs` takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodedObject {
    /// The object.
    pub stored: StoredObject,
    /// 0 for a part or a whole content, else the map's level.
    pub level: u8,
    /// Its place among those of its level.
    pub index: u64,
    /// The content bytes it rebuilds.
    pub content: (u64, u64),
    /// For a map: what it copies, strictly ascending.
    pub bases: Vec<ObjectKey>,
    /// For a map: the bases that are the uploader's own, as places.
    pub parts: Vec<u16>,
}

/// Code one spooled content, off the chain actor.
#[derive(Debug, Clone)]
pub struct SpoolJob {
    /// The session.
    pub session: u64,
    /// The spool directory.
    pub dir: PathBuf,
    /// The content's file.
    pub file: String,
    /// Its length.
    pub len: u64,
    /// The session's bytes are an object its uploader sealed.
    pub sealed: bool,
    /// The content's id; ignored for a sealed object.
    pub content_id: ContentId,
    /// The space objects are coded over.
    pub plan: SpacePlan,
    /// The chain's limits.
    pub limits: BudLimits,
}

/// A finished [`SpoolJob`].
#[derive(Debug)]
pub struct SpoolDone {
    /// The session.
    pub session: u64,
    /// The objects to register, in the order they have to be registered:
    /// parts first, the top map last.
    pub result: Result<Vec<CodedObject>, String>,
}

impl SpoolJob {
    /// Do the work.
    #[must_use]
    pub fn run(self) -> SpoolDone {
        let result = if self.sealed {
            self.sealed_object().map(|o| vec![o])
        } else {
            self.public_objects()
        };
        SpoolDone {
            session: self.session,
            result,
        }
    }

    fn source(&self, offset: u64, len: u64) -> Result<FileRange, String> {
        FileRange::open(&self.dir.join(&self.file), offset, len).map_err(|e| e.to_string())
    }

    fn public_objects(&self) -> Result<Vec<CodedObject>, String> {
        if !needs_parts(self.len, self.limits.max_object_bytes) {
            return Ok(vec![self.public_part(0, 0, self.len)?]);
        }
        let span = part_span(self.limits.max_object_bytes, false).map_err(|e| e.to_string())?;
        let shape = CompositeShape::of(self.len, span).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for (index, (offset, len)) in (0u64..).zip(part_ranges(self.len, span)) {
            out.push(self.public_part(index, offset, len)?);
        }
        let mut below: Vec<(ObjectKey, [u8; 32], (u64, u64))> = out
            .iter()
            .map(|o| {
                let record = &o.stored.record;
                (record.commitment, record.content_id.digest, o.content)
            })
            .collect();
        for level in 1..=shape.levels {
            let mut maps = Vec::new();
            let fanout = usize::try_from(MAP_FANOUT).map_err(|e| e.to_string())?;
            for (index, group) in (0u64..).zip(below.chunks(fanout)) {
                maps.push(self.map(level, index, group, level == shape.levels)?);
            }
            below = maps
                .iter()
                .map(|o| {
                    let record = &o.stored.record;
                    (record.commitment, record.content_id.digest, o.content)
                })
                .collect();
            out.extend(maps);
        }
        Ok(out)
    }

    fn public_part(&self, index: u64, offset: u64, len: u64) -> Result<CodedObject, String> {
        let source = self.source(offset, len)?;
        let coded = |e| format!("{e:?}");
        let upload =
            StreamUpload::public(&source, &Profile::P0, &self.limits, self.plan, &self.dir)
                .map_err(coded)?;
        let (record, roots) = upload.record().map_err(coded)?;
        let digests = upload.segment_digests();
        let kept = fresh_name("object");
        let (head, spooled, payload_len) = upload
            .into_stored(&self.dir.join(&kept))
            .map_err(|e| e.to_string())?;
        // A payload that does not shrink is the content itself, which is on
        // disk already.
        let (file, at) = if spooled {
            (kept, 0)
        } else {
            (self.file.clone(), offset)
        };
        Ok(CodedObject {
            stored: StoredObject {
                record,
                roots,
                digests,
                head,
                file,
                offset: at,
                len: payload_len,
            },
            level: 0,
            index,
            content: (offset, len),
            bases: Vec::new(),
            parts: Vec::new(),
        })
    }

    fn map(
        &self,
        level: u8,
        index: u64,
        group: &[(ObjectKey, [u8; 32], (u64, u64))],
        top: bool,
    ) -> Result<CodedObject, String> {
        let children: Vec<MapChild> = group
            .iter()
            .map(|(key, digest, (_, len))| MapChild {
                key: *key,
                digest: *digest,
                len: *len,
                own: true,
            })
            .collect();
        let plan = map_over(&children).map_err(|e| e.to_string())?;
        let from = group.first().map_or(0, |(_, _, (offset, _))| *offset);
        let id = if top {
            self.content_id
        } else {
            digest_range(&self.source(from, plan.content_len)?)?
        };
        let upload = prepare_public_map(plan.payload, id, &plan.bases, &Profile::P0, self.plan)
            .map_err(|e| format!("{e:?}"))?;
        Ok(CodedObject {
            stored: StoredObject::keep(&self.dir, &upload).map_err(|e| e.to_string())?,
            level,
            index,
            content: (from, plan.content_len),
            bases: plan.bases,
            parts: plan.parts,
        })
    }

    /// An object its uploader sealed: its bytes are coded as they are.
    fn sealed_object(&self) -> Result<CodedObject, String> {
        self.limits
            .admit_object(self.len)
            .map_err(|e| format!("{e:?}"))?;
        let source = self.source(0, self.len)?;
        let mut head = Vec::new();
        source
            .reopen()
            .and_then(|r| r.take(4_096).read_to_end(&mut head))
            .map_err(|e| e.to_string())?;
        let (header, used) = Header::decode_prefix(&head).map_err(|e| format!("{e:?}"))?;
        let least = (SEAL_SALT_LEN as u64)
            .saturating_add(MIN_SEALED_BUCKET_BYTES)
            .saturating_add(SEAL_AUTH_TAG_LEN as u64);
        if !header.is_sealed()
            || header.content_len != 0
            || header.codec != CODEC_RAW
            || header.base.is_some()
            || header.prev_object.is_some()
            || header.context_manifest.is_some()
            || header.payload_len < least
            || (used as u64).checked_add(header.payload_len) != Some(self.len)
        {
            return Err(String::from("the session holds no sealed object"));
        }
        let profile = Profile::P0;
        let seg = Segmentation::new(self.len, &profile).ok_or("no segmentation holds it")?;
        let mut committer =
            SegmentStreamCommitter::new(self.len, &profile).ok_or("no segmentation holds it")?;
        let mut reader = source.reopen().map_err(|e| e.to_string())?;
        let (mut roots, mut bytes, mut last) = (Vec::new(), Vec::new(), 0);
        for index in 0..seg.count() {
            let len = seg
                .len(index)
                .and_then(|l| usize::try_from(l).ok())
                .ok_or("no such segment")?;
            bytes.resize(len, 0);
            reader.read_exact(&mut bytes).map_err(|e| e.to_string())?;
            committer.push(&bytes).map_err(|e| format!("{e:?}"))?;
            let enc = SegmentEncoder::new(index, &bytes, &profile).map_err(|e| format!("{e:?}"))?;
            last = enc.k();
            roots.push(
                code_committed(&enc, &self.plan)
                    .map_err(|e| format!("{e:?}"))?
                    .1,
            );
        }
        let (commitment, digests) = committer
            .finish_with_digests()
            .map_err(|e| format!("{e:?}"))?;
        let record = ObjectRecord {
            content_id: ContentId {
                kind: ContentIdKind::Sealed,
                digest: header.content_digest,
                len: 0,
            },
            object_len: self.len,
            commitment,
            profile,
            codec: header.codec,
            symbols_per_segment: self.plan.full,
            segments_root: segments_root(&roots),
            reference: super::reference::ReferenceFields::default(),
            class: self.plan.class,
            placement_rule: self.plan.rule,
            tail_symbols: self.plan.tail(last).map_err(|e| format!("{e:?}"))?,
        };
        Ok(CodedObject {
            stored: StoredObject {
                record,
                roots,
                digests,
                head: Vec::new(),
                file: self.file.clone(),
                offset: 0,
                len: self.len,
            },
            level: 0,
            index: 0,
            content: (0, self.len),
            bases: Vec::new(),
            parts: Vec::new(),
        })
    }
}

fn digest_range(source: &FileRange) -> Result<ContentId, String> {
    let mut reader = source.reopen().map_err(|e| e.to_string())?;
    let mut hasher = PublicHasher::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let got = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        let Some(bytes) = buffer.get(..got).filter(|b| !b.is_empty()) else {
            return Ok(hasher.finish());
        };
        hasher.update(bytes);
    }
}

/// The waiting shares of one stored segment: coded and cut off the actor.
#[derive(Debug, Clone)]
pub struct SegmentJob {
    /// The spool directory.
    pub dir: PathBuf,
    /// The queued upload it belongs to.
    pub upload: UploadKey,
    /// The key the object is registered under.
    pub key: ObjectKey,
    /// The object.
    pub object: Arc<StoredObject>,
    /// The segment.
    pub segment: u64,
    /// Its waiting shares.
    pub shares: Vec<Share>,
}

impl SegmentJob {
    /// The holders the shares go to.
    pub fn holders(&self) -> impl Iterator<Item = Address> + '_ {
        self.shares.iter().map(|s| s.holder)
    }

    /// Code the segment and cut every share.
    ///
    /// # Errors
    ///
    /// An object that is no longer on disk as it was coded.
    pub fn run(&self) -> Result<Vec<Push>, String> {
        let symbols = self.object.code_segment(&self.dir, self.segment)?;
        let place = usize::try_from(self.segment).map_err(|e| e.to_string())?;
        let path = prove_segment_root(&self.object.roots, place).ok_or("no such segment")?;
        let hint = SegmentHint::of(&self.object.digests, self.segment);
        let mut out = Vec::new();
        let cutter = Cutter::new(&symbols, &path, hint.as_ref());
        for share in &self.shares {
            let batches = cutter.cut(share).map_err(|e| format!("{e:?}"))?;
            out.extend(batches.into_iter().map(|items| Push {
                upload: self.upload,
                holder: share.holder,
                object: self.key,
                segment: self.segment,
                items,
            }));
        }
        Ok(out)
    }
}
