//! The Garden content store.
//!
//! Messages, posts and images are content addressed with Budlum's one
//! content id (`storage::content_id::ContentId`). The Garden chain carries
//! the content id; the bytes live here. Every reader recomputes the id from
//! the bytes it got, so a holder cannot hand out other bytes under the same
//! id.
//!
//! This is the storage seam of a Garden, and B.U.D. 3.0 is the inside of it.
//! Every object a node accepts is coded by the object layer before a byte is
//! written, and the node keeps the object in one of two forms:
//!
//! * the whole object, under its bare content id, while the node is its
//!   author handing it out, while no publication names it yet, or in a
//!   Garden too small for shares;
//! * a share of it, under the content id and a class number, once the
//!   publication is final and the object has its three holders. A share is
//!   one class of the object's symbols, every third one, with the record and
//!   the path of each symbol to the record's symbol root. Any two classes
//!   carry `k + 2` symbols and rebuild the object; one class alone does not.
//!
//! The symbol count of an object is a pure function of its size and the
//! genesis, so every node codes the same symbols and a share made on one
//! phone fits the shares made on the others.
//!
//! A file name is always the 64 hex digits of a content id that was computed
//! here from the bytes, alone or followed by the share suffix and the class.
//! No caller-provided string reaches the file system.

use crate::domain::types::Hash32;
use crate::storage::bud3::custody::{
    prove_symbol_root_path, symbol_leaf, verify_symbol_root_path, PathStep,
};
use crate::storage::bud3::fountain::Symbol;
use crate::storage::bud3::limits::{Bud3Limits, Profile};
use crate::storage::bud3::pipeline::{
    prepare_public_upload, view_public, ObjectRecord, PipelineError, MAX_SYMBOLS_PER_SEGMENT,
};
use crate::storage::bud3::segment::Segmentation;
use crate::storage::content_id::ContentId;
use serde::{Deserialize, Serialize};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default local disk ceiling for one Garden content store (16 GiB).
/// Joining a Garden adopts the host's per-object cap only up to this local
/// budget so a hostile host cannot fill a joiner's disk via genesis limits.
pub const MAX_LOCAL_GARDEN_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// What one object of `len` bytes costs against the local ceiling.
///
/// The ceiling is a budget on disk, and every object is one file: a one-byte
/// publication still costs an inode and a directory entry, and a whole
/// filesystem block where the filesystem does not inline small files.
/// Charging the floor the genesis share already charges keeps the local
/// budget an upper bound on a Garden's disk use instead of a count of the
/// bytes it declares.
const fn charged_bytes(len: u64) -> u64 {
    if len > super::types::MIN_PUBLICATION_CHARGE {
        len
    } else {
        super::types::MIN_PUBLICATION_CHARGE
    }
}

/// The suffix of a file that keeps a share of an object, followed by the
/// class number, beside the files that keep whole objects under their bare
/// content id.
const SHARE_SUFFIX: &str = ".share";

/// The most bytes the coded object may exceed its content by: the BOF-1
/// header and the codec's own framing. A record that claims more is lying
/// about the object it describes.
const MAX_OBJECT_HEADER_BYTES: u64 = 4096;

/// Two symbols over `k`: RFC 6330 rebuilds a segment from `k + 2` symbols
/// with a failure rate near one in a million, where `k` alone fails about
/// once in a hundred.
const SPARE_SYMBOLS: u32 = 2;

/// How many symbols a segment of `k` source symbols is coded into when at
/// most `fan` validators hold an object.
///
/// The symbols fall into `fan` classes by `esi mod fan`, one class per
/// holder, each of `ceil((k + 2) / (fan - 1))` symbols: any `fan - 1` classes
/// together carry at least `k + 2` symbols, so the object survives one
/// holder going away. The count depends on `k` and the genesis only, never on
/// who happens to be present, which is what lets every node code the same
/// symbols. A Garden that places an object on one or two validators keeps
/// whole copies instead, because a class would then be a copy and two more
/// symbols.
#[must_use]
pub fn symbols_per_segment(k: u32, fan: u32) -> u32 {
    let floor = k.saturating_add(SPARE_SYMBOLS);
    if fan < 2 {
        return floor.min(MAX_SYMBOLS_PER_SEGMENT);
    }
    floor
        .div_ceil(fan - 1)
        .saturating_mul(fan)
        .max(floor)
        .min(MAX_SYMBOLS_PER_SEGMENT)
}

/// Source symbols per segment of a coded object, read off its record.
fn source_symbols_of(record: &ObjectRecord) -> Option<u32> {
    let segmentation = Segmentation::new(record.object_len, &record.profile)?;
    u32::try_from(segmentation.source_symbols(0)?).ok()
}

/// One symbol with its path to the symbol root of its segment, so whoever
/// receives it checks it against the record before the decoder sees it.
///
/// WIRING: carried inside `SharePack::symbols` on the `GardenResponse::Shares`
/// wire path (`src/garden/net.rs` and `src/garden/node.rs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenSymbol {
    pub symbol: Symbol,
    pub path: Vec<PathStep>,
}

impl ProvenSymbol {
    /// True when the path folds to the root the record names for the
    /// symbol's segment, at the position its ESI gives it.
    #[must_use]
    pub fn verifies(&self, record: &ObjectRecord) -> bool {
        let Ok(segment) = usize::try_from(self.symbol.segment) else {
            return false;
        };
        let Some(root) = record.symbol_roots.get(segment) else {
            return false;
        };
        self.symbol.esi < record.symbols_per_segment
            && verify_symbol_root_path(
                *root,
                u64::from(record.symbols_per_segment),
                u64::from(self.symbol.esi),
                self.symbol.esi,
                symbol_leaf(&self.symbol.data),
                &self.path,
            )
    }
}

/// The record of one object and some of its symbols, each with its proof.
///
/// This is what travels between nodes: a holder's class, a reader's answer,
/// or the first `k + 2` symbols of a node that still has the whole object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharePack {
    pub record: ObjectRecord,
    pub symbols: Vec<ProvenSymbol>,
}

impl SharePack {
    /// The same pack with every symbol that does not prove itself dropped,
    /// and every `(segment, esi)` kept once. A record that overstates its
    /// symbol count is refused whole, before any path is folded.
    ///
    /// The pack is untrusted input off the wire, so its shape is bounded
    /// before any hash is computed: the record must segment to as many
    /// roots as it names and must not claim more content than an object
    /// may hold; the pack may carry no more symbols than the record has
    /// per segment; and no path may be longer than the tree is deep. A
    /// pack outside these bounds is refused whole, not trimmed, so a peer
    /// cannot spend this node's time with thousands of proofs that would
    /// never fold.
    #[must_use]
    pub fn verified(self) -> Self {
        let empty = Self {
            record: self.record.clone(),
            symbols: Vec::new(),
        };
        let n = self.record.symbols_per_segment;
        if n == 0 || n > MAX_SYMBOLS_PER_SEGMENT || self.record.content_id.len == 0 {
            return empty;
        }
        let Some(segmentation) = Segmentation::new(self.record.object_len, &self.record.profile)
        else {
            return empty;
        };
        let segments = segmentation.count();
        if u64::try_from(self.record.symbol_roots.len()).ok() != Some(segments)
            || self.record.object_len
                > self
                    .record
                    .content_id
                    .len
                    .saturating_add(MAX_OBJECT_HEADER_BYTES)
        {
            return empty;
        }
        let most_symbols = u64::from(n).saturating_mul(segments);
        if count_of(self.symbols.len()) > most_symbols {
            return empty;
        }
        // A tree over `n` leaves is `ceil(log2(n))` levels deep.
        let depth = usize::try_from(u32::BITS - n.saturating_sub(1).leading_zeros()).unwrap_or(0);
        if self.symbols.iter().any(|proven| proven.path.len() > depth) {
            return empty;
        }
        let mut seen = BTreeSet::new();
        let symbols = self
            .symbols
            .into_iter()
            .filter(|proven| {
                seen.insert((proven.symbol.segment, proven.symbol.esi))
                    && proven.verifies(&self.record)
            })
            .collect();
        Self {
            record: self.record,
            symbols,
        }
    }

    /// True when the pack carries `k + 2` symbols of every segment by
    /// itself, the way a pack cut from a whole object does. A class does
    /// not: it needs another class beside it.
    #[must_use]
    pub fn rebuilds_alone(&self) -> bool {
        let Some(segmentation) = Segmentation::new(self.record.object_len, &self.record.profile)
        else {
            return false;
        };
        let mut per_segment: BTreeMap<u64, u64> = BTreeMap::new();
        for proven in &self.symbols {
            *per_segment.entry(proven.symbol.segment).or_insert(0) += 1;
        }
        (0..segmentation.count()).all(|segment| {
            let needed = segmentation
                .source_symbols(segment)
                .unwrap_or(u64::MAX)
                .saturating_add(u64::from(SPARE_SYMBOLS));
            per_segment
                .get(&segment)
                .is_some_and(|have| *have >= needed)
        })
    }

    /// Bytes the symbols occupy, for budgets.
    #[must_use]
    pub fn symbol_bytes(&self) -> u64 {
        self.symbols
            .iter()
            .map(|proven| count_of(proven.symbol.data.len()))
            .fold(0u64, u64::saturating_add)
    }

    /// The bytes two packs of the same record would be keyed by: the
    /// record's own encoding. Records that differ in any field decode apart.
    fn record_key(&self) -> Vec<u8> {
        bincode::serialize(&self.record).unwrap_or_default()
    }
}

/// What a holder keeps of one object: the class, the fan it was cut with and
/// the symbols of that class with their proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ShareFile {
    class: u32,
    fan: u32,
    pack: SharePack,
}

/// Build the proofs of the symbols of one segment that `pick` selects. The
/// leaves are laid out in ESI order, so a symbol's position is its ESI.
fn proven(symbols: &[Symbol], pick: impl Fn(&Symbol) -> bool) -> Vec<ProvenSymbol> {
    let leaves: Vec<(u32, [u8; 32])> = symbols
        .iter()
        .map(|symbol| (symbol.esi, symbol_leaf(&symbol.data)))
        .collect();
    symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| pick(symbol))
        .filter_map(|(position, symbol)| {
            prove_symbol_root_path(&leaves, position).map(|path| ProvenSymbol {
                symbol: symbol.clone(),
                path,
            })
        })
        .collect()
}

/// How many times each B.U.D. 3.0 part ran on this node's production path.
///
/// A Garden that merely links the object layer proves nothing: the question
/// is whether the bytes people publish actually travel through it. Each
/// field counts one part doing its work for a real publication or a real
/// read, so a test can read the counts instead of trusting a call graph.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Bud3PartCounts {
    /// Objects encoded by BOF-1 and committed (`bof1`, `segment`).
    pub objects_coded: u64,
    /// Segments the object was cut into (`segment`).
    pub segments_coded: u64,
    /// RFC 6330 symbols produced (`fountain`).
    pub symbols_made: u64,
    /// Per-segment symbol roots built (`custody`).
    pub symbol_roots: u64,
    /// Objects read back through the view path (`pipeline::view_public`).
    pub objects_viewed: u64,
    /// Symbols consumed to decode those reads (`fountain` decode).
    pub symbols_used: u64,
}

/// How many bytes of coded symbols this node keeps in memory.
///
/// Symbols are the object layer's own form of the content, and keeping them
/// lets a read come back through B.U.D. 3.0 rather than through the byte
/// cache. The budget is deliberately small: the plain bytes are the durable
/// copy, so forgetting symbols costs a node nothing but the shortcut.
const CODED_SYMBOL_BUDGET: u64 = 8 * 1024 * 1024;

/// What B.U.D. 3.0 made of one object.
#[derive(Debug)]
struct CodedObject {
    record: ObjectRecord,
    segments: Vec<Vec<Symbol>>,
    /// Bytes the symbols occupy, for the memory budget.
    footprint: u64,
    /// The first `k + 2` symbols with their proofs, built once on the first
    /// read and handed to every reader after: the proofs cost a tree walk
    /// per symbol and a whole object is read many times.
    reading: Option<SharePack>,
}

/// What cutting an object down to one class produced, off the node's own
/// thread: the class with its proofs and the count of the coding work, so
/// the node's counters still say what the parts did.
#[derive(Debug)]
pub struct CutWork {
    pack: SharePack,
    segments: u64,
    symbols: u64,
    roots: u64,
}

/// A count as a `u64`, saturating instead of casting.
fn count_of(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Where the objects of one Garden live on this node.
#[derive(Debug)]
pub struct GardenContentStore {
    root: Option<PathBuf>,
    memory: BTreeMap<Hash32, Vec<u8>>,
    /// Shares kept in memory when there is no root.
    shares: BTreeMap<Hash32, ShareFile>,
    /// The class and the charged bytes of every share this node keeps, on
    /// disk or in memory.
    share_index: BTreeMap<Hash32, (u32, u64)>,
    /// The most holders the Garden's placement table names: the number of
    /// classes an object's symbols are cut into.
    fan: u32,
    max_object_bytes: usize,
    max_total_bytes: u64,
    total_bytes: u64,
    /// The B.U.D. 3.0 coding of the objects this node accepted, bounded by
    /// `CODED_SYMBOL_BUDGET` and dropped oldest first.
    coded: BTreeMap<Hash32, CodedObject>,
    /// Coding order, so the budget evicts the oldest symbols first.
    coded_order: VecDeque<Hash32>,
    /// Bytes the kept symbols occupy.
    coded_bytes: u64,
    /// What the parts did, for `bud_gardenStatus`.
    parts: Bud3PartCounts,
}

/// The content id and the class a share file name carries, when it is one.
fn share_name(name: &str) -> Option<(Hash32, u32)> {
    let (prefix, class) = name.split_once(SHARE_SUFFIX)?;
    let bytes = hex::decode(prefix).ok()?;
    let content_id = Hash32::try_from(bytes.as_slice()).ok()?;
    if class.is_empty() || !class.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let class: u32 = class.parse().ok()?;
    Some((content_id, class))
}

/// What the files under `root` add up to: the charged bytes of whole objects
/// and shares, and the class of every share. Half-written files are removed.
fn scan_disk(root: &Path) -> (u64, BTreeMap<Hash32, (u32, u64)>) {
    let mut total = 0u64;
    let mut shares = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some((prefix, _)) = name.split_once(".tmp.") {
                if hex::decode(prefix).is_ok_and(|bytes| bytes.len() == 32) {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            if hex::decode(name).is_ok_and(|bytes| bytes.len() == 32) {
                total = total.saturating_add(charged_bytes(meta.len()));
            } else if let Some((content_id, class)) = share_name(name) {
                let charged = charged_bytes(meta.len());
                total = total.saturating_add(charged);
                shares.insert(content_id, (class, charged));
            }
        }
    }
    (total, shares)
}

impl GardenContentStore {
    /// Open a store under `root` using the default local byte ceiling
    /// (`MAX_LOCAL_GARDEN_BYTES`) and three classes. `None` keeps the
    /// objects in memory only.
    #[cfg(test)]
    pub fn open(root: Option<&Path>, max_object_bytes: usize) -> Result<Self, String> {
        Self::open_with_limit(root, max_object_bytes, MAX_LOCAL_GARDEN_BYTES, 3)
    }

    /// Open a store under `root` with an explicit total-bytes ceiling enforced
    /// locally regardless of what a Garden's genesis claims, cutting objects
    /// into `fan` classes of symbols.
    pub fn open_with_limit(
        root: Option<&Path>,
        max_object_bytes: usize,
        max_total_bytes: u64,
        fan: u32,
    ) -> Result<Self, String> {
        let (total_bytes, share_index) = if let Some(root) = root {
            fs::create_dir_all(root)
                .map_err(|e| format!("garden content directory cannot be created: {e}"))?;
            scan_disk(root)
        } else {
            (0, BTreeMap::new())
        };
        Ok(Self {
            root: root.map(Path::to_path_buf),
            memory: BTreeMap::new(),
            shares: BTreeMap::new(),
            share_index,
            fan: fan.max(1),
            max_object_bytes,
            max_total_bytes,
            total_bytes,
            coded: BTreeMap::new(),
            coded_order: VecDeque::new(),
            coded_bytes: 0,
            parts: Bud3PartCounts::default(),
        })
    }

    /// Total object bytes currently held in this store, whole objects and
    /// shares together.
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// How many classes an object's symbols are cut into.
    pub const fn fan(&self) -> u32 {
        self.fan
    }

    /// True when this node keeps the object in either form.
    pub fn holds(&self, content_id: &Hash32) -> bool {
        self.contains(content_id) || self.share_index.contains_key(content_id)
    }

    /// The class of the share this node keeps of `content_id`, if any.
    pub fn share_class(&self, content_id: &Hash32) -> Option<u32> {
        self.share_index.get(content_id).map(|(class, _)| *class)
    }

    /// How many objects this node keeps as a share.
    pub fn shares_held(&self) -> usize {
        self.share_index.len()
    }

    /// True when storing an object of `size` bytes fits within the local cap.
    pub const fn can_fit(&self, size: u64) -> bool {
        self.total_bytes.saturating_add(charged_bytes(size)) <= self.max_total_bytes
    }

    fn path_of(&self, content_id: &Hash32) -> Option<PathBuf> {
        self.root
            .as_ref()
            .map(|root| root.join(hex::encode(content_id)))
    }

    /// Store `bytes` and return their content id.
    pub fn put(&mut self, bytes: &[u8]) -> Result<Hash32, String> {
        if bytes.is_empty() || bytes.len() > self.max_object_bytes {
            return Err(format!(
                "object size {} is outside 1..={} bytes",
                bytes.len(),
                self.max_object_bytes
            ));
        }
        let content_id = ContentId::of(bytes).0;
        // Code the object with B.U.D. 3.0 before a single byte is written.
        // The Garden keeps the plain bytes as its cache, but the object it
        // claims to hold is the coded one: if BOF-1 cannot represent it,
        // this node does not get to say it stored it.
        self.code_and_count(content_id, bytes)?;
        // A node that cannot keep the bytes must not keep the coding
        // either: `get_coded` would otherwise answer for an object this
        // node does not hold.
        match self.store_bytes(content_id, bytes) {
            Ok(()) => Ok(content_id),
            Err(e) => {
                self.drop_coding(&content_id);
                Err(e)
            }
        }
    }

    /// Write the bytes themselves, once the object layer has accepted them.
    fn store_bytes(&mut self, content_id: Hash32, bytes: &[u8]) -> Result<(), String> {
        let len = charged_bytes(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        match self.path_of(&content_id) {
            Some(path) => {
                if !path.is_file() {
                    if !self.can_fit(len) {
                        return Err(format!(
                            "garden local storage limit of {} bytes reached",
                            self.max_total_bytes
                        ));
                    }
                    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
                    let write_res = (|| -> std::io::Result<()> {
                        let mut file = fs::File::create(&tmp)?;
                        file.write_all(bytes)?;
                        file.sync_all()?;
                        fs::rename(&tmp, &path)?;
                        Ok(())
                    })();
                    if let Err(e) = write_res {
                        let _ = fs::remove_file(&tmp);
                        return Err(format!("garden object cannot be written: {e}"));
                    }
                    self.total_bytes = self.total_bytes.saturating_add(len);
                }
            }
            None => {
                if !self.memory.contains_key(&content_id) {
                    if !self.can_fit(len) {
                        return Err(format!(
                            "garden local storage limit of {} bytes reached",
                            self.max_total_bytes
                        ));
                    }
                    self.memory.insert(content_id, bytes.to_vec());
                    self.total_bytes = self.total_bytes.saturating_add(len);
                }
            }
        }
        Ok(())
    }

    /// Reserve local byte budget and return a standalone blocking writer closure
    /// target `(path, charged_len)` so a caller can run disk create/fsync in a
    /// background task while continuing to process consensus events.
    pub fn reserve_background_write(
        &mut self,
        content_id: Hash32,
        bytes: &[u8],
    ) -> Result<Option<(PathBuf, u64)>, String> {
        if bytes.is_empty() || bytes.len() > self.max_object_bytes {
            return Err(format!(
                "object size {} is outside 1..={} bytes",
                bytes.len(),
                self.max_object_bytes
            ));
        }
        // A deposit pushed by a peer takes the same road as a local one: it
        // is coded by B.U.D. 3.0 before the node reserves room for it, so a
        // background write cannot smuggle an object past the object layer.
        self.code_and_count(content_id, bytes)?;
        // Same rule as `put`: a reservation that fails leaves no coding
        // behind for an object this node will not hold.
        match self.reserve_room(content_id, bytes) {
            Ok(room) => Ok(room),
            Err(e) => {
                self.drop_coding(&content_id);
                Err(e)
            }
        }
    }

    /// Account for the bytes of a deposit and say where they go.
    fn reserve_room(
        &mut self,
        content_id: Hash32,
        bytes: &[u8],
    ) -> Result<Option<(PathBuf, u64)>, String> {
        let len = charged_bytes(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if let Some(path) = self.path_of(&content_id) {
            if self.contains(&content_id) {
                return Ok(None);
            }
            if !self.can_fit(len) {
                return Err(format!(
                    "garden local storage limit of {} bytes reached",
                    self.max_total_bytes
                ));
            }
            self.total_bytes = self.total_bytes.saturating_add(len);
            Ok(Some((path, len)))
        } else {
            if !self.memory.contains_key(&content_id) {
                if !self.can_fit(len) {
                    return Err(format!(
                        "garden local storage limit of {} bytes reached",
                        self.max_total_bytes
                    ));
                }
                self.memory.insert(content_id, bytes.to_vec());
                self.total_bytes = self.total_bytes.saturating_add(len);
            }
            Ok(None)
        }
    }

    /// Release a previously reserved background write charge (on write failure
    /// or when the target file already existed on disk).
    pub const fn release_background_charge(&mut self, charged_len: u64) {
        self.total_bytes = self.total_bytes.saturating_sub(charged_len);
    }

    /// Write `bytes` atomically to `path` on a blocking thread. Returns
    /// `Ok(true)` when a new file was materialized, `Ok(false)` when `path`
    /// already existed (using atomic `hard_link` so two concurrent writers for
    /// the same content id never both claim `Ok(true)` and double-charge the
    /// store's byte ceiling).
    pub fn write_object_file_blocking(path: PathBuf, bytes: &[u8]) -> Result<bool, String> {
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
            return Ok(false);
        }
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
        let write_res = (|| -> std::io::Result<bool> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            match fs::hard_link(&tmp, &path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp);
                    Ok(true)
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&tmp);
                    Ok(false)
                }
                Err(e) => Err(e),
            }
        })();
        match write_res {
            Ok(created) => Ok(created),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(format!("garden object cannot be written: {e}"))
            }
        }
    }

    /// Store bytes received from a peer, but only under the id they hash to.
    pub fn put_verified(&mut self, expected: &Hash32, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() || bytes.len() > self.max_object_bytes {
            return Err(format!(
                "object size {} is outside 1..={} bytes",
                bytes.len(),
                self.max_object_bytes
            ));
        }
        if ContentId::of(bytes).0 != *expected {
            return Err("received bytes do not hash to the requested content id".into());
        }
        self.put(bytes).map(|_| ())
    }

    /// Code an object once and record what the parts did.
    fn code_and_count(&mut self, content_id: Hash32, bytes: &[u8]) -> Result<(), String> {
        if self.coded.contains_key(&content_id) {
            return Ok(());
        }
        let coded = Self::code_object(bytes, self.fan)?;
        let (segments, symbols, roots) = Self::work_of(&coded);
        self.count_work(segments, symbols, roots);
        self.coded_bytes = self.coded_bytes.saturating_add(coded.footprint);
        self.coded.insert(content_id, coded);
        self.coded_order.push_back(content_id);
        // Keep the newest coding even when it alone exceeds the budget: a
        // node that just coded an object should be able to serve it once.
        while self.coded_bytes > CODED_SYMBOL_BUDGET && self.coded_order.len() > 1 {
            let Some(old) = self.coded_order.pop_front() else {
                break;
            };
            self.forget_coding(&old);
        }
        Ok(())
    }

    /// How much the parts did to code one object: segments, symbols, roots.
    fn work_of(coded: &CodedObject) -> (u64, u64, u64) {
        let segments = count_of(coded.segments.len());
        let symbols = coded
            .segments
            .iter()
            .map(|segment| count_of(segment.len()))
            .fold(0u64, u64::saturating_add);
        let roots = count_of(coded.record.symbol_roots.len());
        (segments, symbols, roots)
    }

    /// Record one object's coding in the counters.
    const fn count_work(&mut self, segments: u64, symbols: u64, roots: u64) {
        self.parts.objects_coded = self.parts.objects_coded.saturating_add(1);
        self.parts.segments_coded = self.parts.segments_coded.saturating_add(segments);
        self.parts.symbols_made = self.parts.symbols_made.saturating_add(symbols);
        self.parts.symbol_roots = self.parts.symbol_roots.saturating_add(roots);
    }

    /// Drop one coding entirely, symbols and its place in the order.
    fn drop_coding(&mut self, content_id: &Hash32) {
        self.forget_coding(content_id);
        self.coded_order.retain(|id| id != content_id);
    }

    /// Drop the symbols of one object, keeping the counters as they are.
    fn forget_coding(&mut self, content_id: &Hash32) {
        if let Some(old) = self.coded.remove(content_id) {
            self.coded_bytes = self.coded_bytes.saturating_sub(old.footprint);
        }
    }

    /// Run the bytes through the B.U.D. 3.0 upload pipeline.
    ///
    /// The Garden uses profile P0 and the testnet limits. A Garden object is
    /// small by construction: the ceiling is `max_object_bytes`, far under
    /// the segment capacity, so the usual result is a single segment. The
    /// symbol count is the canonical one for the object's `k` and `fan`, so
    /// every node that codes these bytes makes the same symbols and the
    /// same record.
    fn code_object(bytes: &[u8], fan: u32) -> Result<CodedObject, String> {
        let profile = Profile::P0;
        let limits = Bud3Limits::TESTNET_DEFAULT;
        let coded_by =
            |e: PipelineError| format!("garden object cannot be coded by B.U.D. 3.0: {e:?}");
        // The pipeline does not code the content, it codes the object built
        // from it: a codec may shrink the bytes and a header grows them, so
        // the source-symbol count `k` is only known inside. Guess from the
        // content; when the guess is short the error carries the real `k`.
        // Either way the record then says what `k` is, and when the count
        // used was not the canonical one for it, the object is coded once
        // more with that count.
        let guess = u32::try_from(bytes.len().div_ceil(usize::from(profile.symbol_size)))
            .unwrap_or(profile.k_max)
            .max(1);
        let mut used = symbols_per_segment(guess, fan);
        let mut prepared = match prepare_public_upload(bytes, &profile, &limits, used) {
            Err(PipelineError::TooFewSymbols { k, .. }) => {
                used = symbols_per_segment(k, fan);
                prepare_public_upload(bytes, &profile, &limits, used)
            }
            first => first,
        }
        .map_err(coded_by)?;
        let k = source_symbols_of(&prepared.record)
            .ok_or_else(|| "garden object has no segmentation".to_string())?;
        let canonical = symbols_per_segment(k, fan);
        if canonical != used {
            prepared =
                prepare_public_upload(bytes, &profile, &limits, canonical).map_err(coded_by)?;
        }
        let footprint = prepared
            .segments
            .iter()
            .flatten()
            .map(|symbol| count_of(symbol.data.len()))
            .fold(0u64, u64::saturating_add);
        Ok(CodedObject {
            record: prepared.record,
            segments: prepared.segments,
            footprint,
            reading: None,
        })
    }

    /// Rebuild an object from its B.U.D. 3.0 symbols instead of from the
    /// cached bytes.
    ///
    /// This is the read that proves the object layer is real: it ignores the
    /// stored copy, decodes the symbols that `put` produced, and checks the
    /// result against the content id the chain carries.
    pub fn get_coded(&mut self, content_id: &Hash32) -> Option<Vec<u8>> {
        let coded = self.coded.get(content_id)?;
        let symbols: Vec<Symbol> = coded.segments.iter().flatten().cloned().collect();
        let used = count_of(symbols.len());
        let bytes = view_public(&coded.record, symbols).ok()?;
        if ContentId::of(&bytes).0 != *content_id {
            return None;
        }
        self.parts.objects_viewed = self.parts.objects_viewed.saturating_add(1);
        self.parts.symbols_used = self.parts.symbols_used.saturating_add(used);
        Some(bytes)
    }

    /// The B.U.D. 3.0 record of a held object, if this node coded it.
    #[must_use]
    pub fn record_of(&self, content_id: &Hash32) -> Option<&ObjectRecord> {
        self.coded.get(content_id).map(|c| &c.record)
    }

    /// What the B.U.D. 3.0 parts have done on this node.
    #[must_use]
    pub const fn part_counts(&self) -> Bud3PartCounts {
        self.parts
    }

    // -----------------------------------------------------------------------
    // Shares
    // -----------------------------------------------------------------------

    /// The path of the share file of `content_id` in `class`.
    fn share_path(&self, content_id: &Hash32, class: u32) -> Option<PathBuf> {
        self.root
            .as_ref()
            .map(|root| root.join(format!("{}{SHARE_SUFFIX}{class}", hex::encode(content_id))))
    }

    /// The share this node keeps of `content_id`, read back whole.
    fn share_file(&self, content_id: &Hash32) -> Option<ShareFile> {
        let (class, _) = self.share_index.get(content_id)?;
        match self.share_path(content_id, *class) {
            Some(path) => bincode::deserialize(&fs::read(path).ok()?).ok(),
            None => self.shares.get(content_id).cloned(),
        }
    }

    /// Keep `pack` as this node's share of `content_id` in `class`.
    ///
    /// The new share is written before an older class goes, so a crash in
    /// between leaves the node with more than it meant to keep, never less.
    fn write_share(
        &mut self,
        content_id: Hash32,
        class: u32,
        pack: SharePack,
    ) -> Result<(), String> {
        let previous = self.share_index.get(&content_id).copied();
        if previous.is_some_and(|(old, _)| old == class) {
            return Ok(());
        }
        let file = ShareFile {
            class,
            fan: self.fan,
            pack,
        };
        let bytes = bincode::serialize(&file)
            .map_err(|e| format!("garden share cannot be encoded: {e}"))?;
        let charged = charged_bytes(count_of(bytes.len()));
        let released = previous.map_or(0, |(_, old)| old);
        if self
            .total_bytes
            .saturating_sub(released)
            .saturating_add(charged)
            > self.max_total_bytes
        {
            return Err(format!(
                "garden local storage limit of {} bytes reached",
                self.max_total_bytes
            ));
        }
        match self.share_path(&content_id, class) {
            Some(path) => {
                let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
                let written = (|| -> std::io::Result<()> {
                    let mut file = fs::File::create(&tmp)?;
                    file.write_all(&bytes)?;
                    file.sync_all()?;
                    fs::rename(&tmp, &path)?;
                    Ok(())
                })();
                if let Err(e) = written {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("garden share cannot be written: {e}"));
                }
                if let Some(old) = previous.and_then(|(old, _)| self.share_path(&content_id, old)) {
                    let _ = fs::remove_file(old);
                }
            }
            None => {
                self.shares.insert(content_id, file);
            }
        }
        self.share_index.insert(content_id, (class, charged));
        self.total_bytes = self
            .total_bytes
            .saturating_sub(released)
            .saturating_add(charged);
        Ok(())
    }

    /// Drop the whole copy and the coding of `content_id`, keeping the share:
    /// for a holder that already keeps its class when a whole copy arrives.
    pub fn forget_whole(&mut self, content_id: &Hash32) {
        self.drop_coding(content_id);
        self.drop_whole(content_id);
    }

    /// Drop the share of `content_id`, keeping any whole copy: for a holder
    /// in a Garden that shrank to where whole copies are the rule again.
    pub fn drop_share(&mut self, content_id: &Hash32) {
        self.remove_share(content_id);
    }

    /// Drop whatever share this node keeps of `content_id`.
    fn remove_share(&mut self, content_id: &Hash32) {
        let Some((class, charged)) = self.share_index.remove(content_id) else {
            return;
        };
        match self.share_path(content_id, class) {
            Some(path) => {
                let _ = fs::remove_file(path);
            }
            None => {
                self.shares.remove(content_id);
            }
        }
        self.total_bytes = self.total_bytes.saturating_sub(charged);
    }

    /// The symbols of `class` of a coded object, with their proofs.
    fn class_pack(coded: &CodedObject, class: u32, fan: u32) -> SharePack {
        let symbols = coded
            .segments
            .iter()
            .flat_map(|segment| proven(segment, |symbol| symbol.esi % fan == class))
            .collect();
        SharePack {
            record: coded.record.clone(),
            symbols,
        }
    }

    /// The first `k + 2` symbols of every segment of a coded object, with
    /// their proofs: what a node that has the whole object hands a reader.
    fn reading_pack(coded: &CodedObject) -> Option<SharePack> {
        let enough = source_symbols_of(&coded.record)?.saturating_add(SPARE_SYMBOLS);
        let symbols = coded
            .segments
            .iter()
            .flat_map(|segment| proven(segment, |symbol| symbol.esi < enough))
            .collect();
        Some(SharePack {
            record: coded.record.clone(),
            symbols,
        })
    }

    /// Code `bytes` and keep only `class` of the symbols, with their proofs,
    /// ready for `adopt_share`. This is the slow part of taking a share:
    /// a fountain coding and one tree walk per kept symbol. It needs no
    /// store, so a node runs it off its own thread for a large object.
    pub fn cut_class(
        content_id: &Hash32,
        bytes: &[u8],
        fan: u32,
        class: u32,
        max_object_bytes: usize,
    ) -> Result<CutWork, String> {
        if bytes.is_empty() || bytes.len() > max_object_bytes {
            return Err(format!(
                "object size {} is outside 1..={max_object_bytes} bytes",
                bytes.len()
            ));
        }
        if ContentId::of(bytes).0 != *content_id {
            return Err("bytes do not hash to the content id they were cut for".into());
        }
        if class >= fan {
            return Err(format!("share class {class} is outside 0..{fan}"));
        }
        let coded = Self::code_object(bytes, fan)?;
        let (segments, symbols, roots) = Self::work_of(&coded);
        Ok(CutWork {
            pack: Self::class_pack(&coded, class, fan),
            segments,
            symbols,
            roots,
        })
    }

    /// Keep the class `cut_class` produced as this node's share of
    /// `content_id`, count the coding, and let the whole copy and its
    /// coding go. The record in the work must be for these bytes: a share
    /// for another content id is refused before anything is written.
    pub fn adopt_share(
        &mut self,
        content_id: &Hash32,
        class: u32,
        work: CutWork,
    ) -> Result<(), String> {
        if work.pack.record.content_id.len == 0 || class >= self.fan {
            return Err("the cut does not describe a share this store can keep".into());
        }
        if work
            .pack
            .symbols
            .iter()
            .any(|proven| proven.symbol.esi % self.fan != class)
        {
            return Err("the cut carries symbols of another class".into());
        }
        self.count_work(work.segments, work.symbols, work.roots);
        self.write_share(*content_id, class, work.pack)?;
        self.drop_whole(content_id);
        self.drop_coding(content_id);
        Ok(())
    }

    /// The content ids this node keeps a share of, in id order.
    pub fn share_ids(&self) -> Vec<Hash32> {
        self.share_index.keys().copied().collect()
    }

    /// What this node can hand a reader of `content_id`: its share, or the
    /// first `k + 2` symbols of the whole object it holds.
    pub fn share_pack(&mut self, content_id: &Hash32) -> Option<SharePack> {
        if let Some(file) = self.share_file(content_id) {
            return Some(file.pack);
        }
        if !self.coded.contains_key(content_id) {
            let bytes = self.get(content_id)?;
            self.code_and_count(*content_id, &bytes).ok()?;
        }
        let coded = self.coded.get(content_id)?;
        if let Some(reading) = &coded.reading {
            return Some(reading.clone());
        }
        let reading = Self::reading_pack(coded)?;
        if let Some(coded) = self.coded.get_mut(content_id) {
            coded.reading = Some(reading.clone());
        }
        Some(reading)
    }

    /// Rebuild `content_id` from packs gathered from other nodes.
    ///
    /// Every symbol is checked against the record it came with, records are
    /// kept apart, and a group counts only when it yields bytes that hash to
    /// `content_id`. So a lying holder can add nothing to an honest group
    /// and take nothing from it. Answers the bytes and the verified symbols
    /// that produced them, which a relay hands on as they are.
    pub fn decode(
        &mut self,
        content_id: &Hash32,
        packs: Vec<SharePack>,
    ) -> Option<(Vec<u8>, SharePack)> {
        let mut groups: BTreeMap<Vec<u8>, SharePack> = BTreeMap::new();
        for pack in packs {
            let pack = pack.verified();
            if pack.symbols.is_empty() {
                continue;
            }
            match groups.entry(pack.record_key()) {
                Entry::Vacant(slot) => {
                    slot.insert(pack);
                }
                Entry::Occupied(mut slot) => slot.get_mut().symbols.extend(pack.symbols),
            }
        }
        for mut group in groups.into_values() {
            if group.record.content_id.len > count_of(self.max_object_bytes) {
                continue;
            }
            let mut seen = BTreeSet::new();
            group
                .symbols
                .retain(|proven| seen.insert((proven.symbol.segment, proven.symbol.esi)));
            let symbols: Vec<Symbol> = group
                .symbols
                .iter()
                .map(|proven| proven.symbol.clone())
                .collect();
            let used = count_of(symbols.len());
            let Ok(bytes) = view_public(&group.record, symbols) else {
                continue;
            };
            if bytes.is_empty()
                || bytes.len() > self.max_object_bytes
                || ContentId::of(&bytes).0 != *content_id
            {
                continue;
            }
            self.parts.objects_viewed = self.parts.objects_viewed.saturating_add(1);
            self.parts.symbols_used = self.parts.symbols_used.saturating_add(used);
            return Some((bytes, group));
        }
        None
    }

    /// Read an object and check it against its content id.
    pub fn get(&self, content_id: &Hash32) -> Option<Vec<u8>> {
        let bytes = match self.path_of(content_id) {
            Some(path) => fs::read(path).ok()?,
            None => self.memory.get(content_id)?.clone(),
        };
        (ContentId::of(&bytes).0 == *content_id).then_some(bytes)
    }

    pub fn contains(&self, content_id: &Hash32) -> bool {
        self.path_of(content_id).map_or_else(
            || self.memory.contains_key(content_id),
            |path| path.is_file(),
        )
    }

    /// The byte length of a stored object, without reading it.
    pub fn stored_len(&self, content_id: &Hash32) -> Option<u64> {
        self.path_of(content_id).map_or_else(
            || {
                self.memory
                    .get(content_id)
                    .and_then(|bytes| u64::try_from(bytes.len()).ok())
            },
            |path| {
                fs::metadata(path)
                    .ok()
                    .filter(fs::Metadata::is_file)
                    .map(|meta| meta.len())
            },
        )
    }

    /// Drop one object, whole or as a share, when this node no longer holds
    /// it.
    pub fn remove(&mut self, content_id: &Hash32) {
        // The coding goes with the object. The counters do not move: they
        // record work this node did, and dropping the result later does not
        // undo it.
        self.drop_coding(content_id);
        self.drop_whole(content_id);
        self.remove_share(content_id);
    }

    /// Drop the whole copy of one object, leaving any share and the coding.
    fn drop_whole(&mut self, content_id: &Hash32) {
        match self.path_of(content_id) {
            Some(path) => {
                let len = fs::metadata(&path)
                    .ok()
                    .filter(fs::Metadata::is_file)
                    .map_or(0, |meta| charged_bytes(meta.len()));
                if fs::remove_file(path).is_ok() {
                    self.total_bytes = self.total_bytes.saturating_sub(len);
                }
            }
            None => {
                if let Some(bytes) = self.memory.remove(content_id) {
                    let len = charged_bytes(u64::try_from(bytes.len()).unwrap_or(0));
                    self.total_bytes = self.total_bytes.saturating_sub(len);
                }
            }
        }
    }

    /// Remove every stored object whose content id is not in `keep`.
    /// Called on startup so orphaned files left from earlier runs cannot
    /// linger unaccounted on disk.
    pub(crate) fn prune_unaccounted(&mut self, keep: &BTreeSet<Hash32>) -> usize {
        let mut removed = 0usize;
        let before = self.memory.len();
        self.memory.retain(|id, _| keep.contains(id));
        let dropped: Vec<Hash32> = self
            .coded
            .keys()
            .filter(|id| !keep.contains(*id))
            .copied()
            .collect();
        for id in dropped {
            self.forget_coding(&id);
        }
        self.coded_order.retain(|id| keep.contains(id));
        removed = removed.saturating_add(before.saturating_sub(self.memory.len()));
        let orphan_shares: Vec<Hash32> = self
            .share_index
            .keys()
            .filter(|id| !keep.contains(*id))
            .copied()
            .collect();
        for id in orphan_shares {
            self.remove_share(&id);
            removed = removed.saturating_add(1);
        }
        if let Some(root) = self.root.clone() {
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let whole = hex::decode(name)
                        .ok()
                        .and_then(|bytes| Hash32::try_from(bytes.as_slice()).ok());
                    let share = share_name(name);
                    let known = match (whole, share) {
                        (Some(id), _) => keep.contains(&id),
                        (None, Some((id, class))) => {
                            keep.contains(&id) && self.share_class(&id) == Some(class)
                        }
                        (None, None) => false,
                    };
                    if !known && fs::remove_file(&path).is_ok() {
                        removed = removed.saturating_add(1);
                    }
                }
            }
            let (total, shares) = scan_disk(&root);
            self.total_bytes = total;
            self.share_index = shares;
        } else {
            let whole = self
                .memory
                .values()
                .map(|bytes| charged_bytes(u64::try_from(bytes.len()).unwrap_or(0)))
                .fold(0u64, u64::saturating_add);
            let shares = self
                .share_index
                .values()
                .map(|(_, charged)| *charged)
                .fold(0u64, u64::saturating_add);
            self.total_bytes = whole.saturating_add(shares);
        }
        removed
    }

    /// Delete every object and the directory itself.
    pub fn wipe(&mut self) -> Result<(), String> {
        self.memory.clear();
        self.shares.clear();
        self.share_index.clear();
        self.coded.clear();
        self.coded_order.clear();
        self.coded_bytes = 0;
        self.total_bytes = 0;
        if let Some(root) = &self.root {
            if root.exists() {
                fs::remove_dir_all(root)
                    .map_err(|e| format!("garden content directory cannot be removed: {e}"))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garden_store_reads_back_what_it_stored_under_the_budlum_content_id() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("garden");
        let mut store = GardenContentStore::open(Some(&root), 1024).unwrap();
        let id = store.put(b"hello garden").unwrap();
        assert_eq!(id, ContentId::of(b"hello garden").0);
        assert_eq!(store.get(&id).unwrap(), b"hello garden");
        assert!(store.contains(&id));
        assert_eq!(store.stored_len(&id), Some(12));
        assert_eq!(store.stored_len(&[0u8; 32]), None);
        assert!(store.put(&[0u8; 2048]).is_err());
        assert!(store.put(&[]).is_err());
    }

    #[test]
    fn garden_store_refuses_bytes_that_do_not_match_the_content_id() {
        let mut store = GardenContentStore::open(None, 1024).unwrap();
        let id = ContentId::of(b"real").0;
        assert!(store.put_verified(&id, b"fake").is_err());
        assert!(!store.contains(&id));
        store.put_verified(&id, b"real").unwrap();
        assert_eq!(store.get(&id).unwrap(), b"real");
    }

    #[test]
    fn garden_store_detects_bytes_changed_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("garden");
        let mut store = GardenContentStore::open(Some(&root), 1024).unwrap();
        let id = store.put(b"original").unwrap();
        fs::write(root.join(hex::encode(id)), b"tampered").unwrap();
        assert!(store.get(&id).is_none());
    }

    #[test]
    fn garden_store_wipe_leaves_nothing_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("garden");
        let mut store = GardenContentStore::open(Some(&root), 1024).unwrap();
        let id = store.put(b"gone soon").unwrap();
        store.wipe().unwrap();
        assert!(!root.exists());
        assert!(store.get(&id).is_none());
    }

    #[test]
    fn garden_store_prunes_unaccounted_files_on_startup() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("garden");
        let mut store = GardenContentStore::open(Some(&root), 1024).unwrap();
        let kept = store.put(b"published").unwrap();
        let orphan = store.put(b"unaccounted").unwrap();
        let stale_tmp = root.join(format!("{}.tmp.1.0", hex::encode(kept)));
        fs::write(&stale_tmp, b"partial").unwrap();
        let mut keep = BTreeSet::new();
        keep.insert(kept);
        let removed = store.prune_unaccounted(&keep);
        assert_eq!(removed, 2);
        assert!(store.contains(&kept));
        assert!(!store.contains(&orphan));
        assert!(!stale_tmp.exists());
    }

    #[test]
    fn garden_store_put_verified_checks_size_before_hashing() {
        let mut store = GardenContentStore::open(None, 8).unwrap();
        let oversized = vec![7u8; 16];
        let id = ContentId::of(&oversized).0;
        let err = store.put_verified(&id, &oversized).unwrap_err();
        assert!(err.contains("outside 1..=8"), "{err}");
        assert!(!store.contains(&id));
    }

    #[test]
    fn garden_store_enforces_local_total_byte_ceiling_and_reclaims_on_remove() {
        let floor = crate::garden::types::MIN_PUBLICATION_CHARGE;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("garden");
        let mut store =
            GardenContentStore::open_with_limit(Some(&root), 16, floor + 1024, 3).unwrap();
        let a = store.put(&[1u8; 12]).unwrap();
        assert_eq!(store.total_bytes(), floor);
        // Re-putting identical bytes is idempotent and does not double-count.
        assert_eq!(store.put(&[1u8; 12]).unwrap(), a);
        assert_eq!(store.total_bytes(), floor);
        // A second 12-byte object still costs `floor` bytes on disk, exceeding
        // `floor + 1024`, so tiny-object amplification is refused.
        let err = store.put(&[2u8; 12]).unwrap_err();
        assert!(err.contains("local storage limit"), "{err}");
        assert_eq!(store.total_bytes(), floor);
        // Atomic `write_object_file_blocking` claims `Ok(true)` once and `Ok(false)` on duplicate,
        // and stale `<64hex>.tmp.*` files are purged on reopen without inflating quota.
        let dup_id = ContentId::of(&[9u8; 12]).0;
        let dup_path = root.join(hex::encode(dup_id));
        assert!(
            GardenContentStore::write_object_file_blocking(dup_path.clone(), &[9u8; 12]).unwrap()
        );
        assert!(
            !GardenContentStore::write_object_file_blocking(dup_path.clone(), &[9u8; 12]).unwrap()
        );
        let stale = root.join(format!("{}.tmp.99999.0", hex::encode([0xABu8; 32])));
        fs::write(&stale, b"partial").unwrap();
        let reopened = GardenContentStore::open_with_limit(Some(&root), 16, floor * 4, 3).unwrap();
        assert!(
            !stale.exists(),
            "orphan .tmp.* file must be cleaned on open"
        );
        assert_eq!(reopened.total_bytes(), floor * 2);
        fs::remove_file(&dup_path).unwrap();
        // Removing `a` reclaims the full floor charge so the new object fits.
        store.remove(&a);
        assert_eq!(store.total_bytes(), 0);
        let b = store.put(&[2u8; 12]).unwrap();
        assert_eq!(store.total_bytes(), floor);
        assert!(store.contains(&b));
        // Re-opening from disk recovers the accurate floor-charged byte count.
        let reopened = GardenContentStore::open_with_limit(Some(&root), 16, 2 * floor, 3).unwrap();
        assert_eq!(reopened.total_bytes(), floor);
        assert!(reopened.can_fit(1));
        assert!(reopened.can_fit(floor));
        assert!(!reopened.can_fit(floor + 1));
    }

    #[test]
    fn reserve_background_write_is_idempotent_when_object_already_on_disk() {
        let floor = crate::garden::types::MIN_PUBLICATION_CHARGE;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("garden");
        // Budget fits one object plus spare headroom, not two full charges.
        let mut store =
            GardenContentStore::open_with_limit(Some(&root), 64, floor + 512, 3).unwrap();
        let payload = [0x42u8; 24];
        let id = store.put(&payload).unwrap();
        assert_eq!(store.total_bytes(), floor);

        // Re-reserving the exact already-stored object must succeed without
        // charging a second slot or pushing total_bytes past the cap.
        let reservation = store
            .reserve_background_write(id, &payload)
            .expect("idempotent background deposit for an existing object must fit");
        assert!(
            reservation.is_none(),
            "existing valid object need not schedule another disk write"
        );
        assert_eq!(store.total_bytes(), floor);
    }

    #[test]
    fn put_codes_the_object_and_get_coded_rebuilds_it_from_symbols() {
        let mut store = GardenContentStore::open(None, 1024 * 1024).unwrap();
        // Not a round number of symbols, and compressible, so the coded
        // object is genuinely a different length from the content.
        let payload: Vec<u8> = (0..9_001u32)
            .map(|i| u8::try_from(i % 7).unwrap_or(0))
            .collect();
        let id = store.put(&payload).unwrap();

        let parts = store.part_counts();
        assert_eq!(parts.objects_coded, 1, "put must code the object once");
        assert!(parts.segments_coded >= 1, "the object must be segmented");
        assert!(
            parts.symbols_made > parts.segments_coded,
            "every segment must carry repair symbols beyond its source ones"
        );
        assert_eq!(
            parts.symbol_roots, parts.segments_coded,
            "custody must build one symbol root per segment"
        );

        let record = store.record_of(&id).expect("a coded object has a record");
        assert_eq!(
            record.content_id.len,
            u64::try_from(payload.len()).unwrap(),
            "the record must name the content length"
        );

        // The read goes through the fountain decoder, not the cached bytes.
        let seen = store.get_coded(&id).expect("the symbols must decode");
        assert_eq!(seen, payload, "B.U.D. 3.0 must return the original bytes");
        let after = store.part_counts();
        assert_eq!(after.objects_viewed, 1, "the view path must be counted");
        assert_eq!(
            after.symbols_used, parts.symbols_made,
            "the decode must consume the symbols the upload produced"
        );

        // Dropping the object drops its coding, but not the record of work.
        store.remove(&id);
        assert!(store.get_coded(&id).is_none(), "the coding must go too");
        assert_eq!(
            store.part_counts().objects_coded,
            1,
            "counters record work done, so removal must not rewind them"
        );
    }

    /// Cut `bytes` down to `class` and keep it in `store`, the way the node
    /// does in two steps: the coding off its thread, the adoption on it.
    fn keep(store: &mut GardenContentStore, id: &Hash32, bytes: &[u8], class: u32) {
        let work = GardenContentStore::cut_class(id, bytes, store.fan(), class, 1 << 20).unwrap();
        store.adopt_share(id, class, work).unwrap();
    }

    /// Bytes that no codec shortens, so the coded object is about as long as
    /// the content and a share is visibly smaller than the whole.
    fn noisy(len: usize) -> Vec<u8> {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                u8::try_from(state & 0xff).unwrap_or(0)
            })
            .collect()
    }

    #[test]
    fn symbol_count_is_a_function_of_k_alone_and_any_two_classes_hold_k_plus_two() {
        // Three classes, each of ceil((k + 2) / 2) symbols.
        assert_eq!(symbols_per_segment(1, 3), 6);
        assert_eq!(symbols_per_segment(10, 3), 18);
        assert_eq!(symbols_per_segment(11, 3), 21);
        assert_eq!(symbols_per_segment(1_441, 3), 2_166);
        for k in [1u32, 2, 3, 10, 11, 100, 1_441, 4_096] {
            let n = symbols_per_segment(k, 3);
            let per_class = n / 3;
            assert_eq!(n % 3, 0, "k={k}");
            assert!(2 * per_class >= k + 2, "k={k}: two classes must decode");
            assert!(per_class < k + 2 || k < 2, "k={k}: one class must not");
            assert!(n <= MAX_SYMBOLS_PER_SEGMENT, "k={k}");
        }
        // One or two holders keep whole copies; the count still makes sense.
        assert_eq!(symbols_per_segment(10, 1), 12);
        assert_eq!(symbols_per_segment(10, 2), 24);
    }

    #[test]
    fn a_share_is_smaller_than_the_object_and_two_shares_rebuild_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("garden");
        let payload = noisy(30_000);
        let id = ContentId::of(&payload).0;

        // Three holders cut the same object into their three classes.
        let mut holders: Vec<GardenContentStore> = (0..3u32)
            .map(|class| {
                let mut store =
                    GardenContentStore::open(Some(&root.join(class.to_string())), 1 << 20).unwrap();
                store.put(&payload).unwrap();
                assert!(store.contains(&id));
                keep(&mut store, &id, &payload, class);
                let charged = store.total_bytes();
                keep(&mut store, &id, &payload, class);
                assert_eq!(
                    store.total_bytes(),
                    charged,
                    "the same class twice is one share"
                );
                store
            })
            .collect();
        for (class, store) in holders.iter().enumerate() {
            assert!(!store.contains(&id), "the whole object must be gone");
            assert!(store.holds(&id));
            assert_eq!(store.share_class(&id), u32::try_from(class).ok());
            assert!(
                store.total_bytes() < 30_000,
                "class {class} keeps {} bytes of a 30000-byte object",
                store.total_bytes()
            );
            assert!(store.total_bytes() > 0);
        }

        // Every kept symbol proves itself against the record.
        let packs: Vec<SharePack> = holders
            .iter_mut()
            .map(|store| store.share_pack(&id).unwrap())
            .collect();
        for pack in &packs {
            let verified = pack.clone().verified();
            assert_eq!(verified.symbols.len(), pack.symbols.len());
            assert!(pack
                .symbols
                .iter()
                .all(|p| p.symbol.esi % 3 == pack.symbols[0].symbol.esi % 3));
        }

        // One class alone does not decode; any two do.
        let mut reader = GardenContentStore::open(None, 1 << 20).unwrap();
        assert!(reader.decode(&id, vec![packs[0].clone()]).is_none());
        for (a, b) in [(0, 1), (1, 2), (0, 2)] {
            let (bytes, used) = reader
                .decode(&id, vec![packs[a].clone(), packs[b].clone()])
                .unwrap_or_else(|| panic!("classes {a} and {b} must decode"));
            assert_eq!(bytes, payload);
            assert!(used.symbols.len() >= packs[a].symbols.len());
        }
        assert_eq!(reader.part_counts().objects_viewed, 3);

        // A share survives a restart with its class and its charge.
        let reopened = GardenContentStore::open(Some(&root.join("1")), 1 << 20).unwrap();
        assert_eq!(reopened.share_class(&id), Some(1));
        assert_eq!(reopened.total_bytes(), holders[1].total_bytes());
        assert!(!reopened.contains(&id));
    }

    #[test]
    fn a_tampered_or_foreign_symbol_is_dropped_before_the_decoder_sees_it() {
        let payload = noisy(12_000);
        let other = noisy(12_001);
        let id = ContentId::of(&payload).0;
        let mut a = GardenContentStore::open(None, 1 << 20).unwrap();
        let mut b = GardenContentStore::open(None, 1 << 20).unwrap();
        keep(&mut a, &id, &payload, 0);
        keep(&mut b, &id, &payload, 1);
        let honest_a = a.share_pack(&id).unwrap();
        let honest_b = b.share_pack(&id).unwrap();

        // Flip one byte in a symbol: its path no longer folds to the root.
        let mut tampered = honest_a.clone();
        tampered.symbols[0].symbol.data[0] ^= 0x01;
        let kept = tampered.clone().verified();
        assert_eq!(kept.symbols.len(), honest_a.symbols.len() - 1);

        // A pack whose record is for another object is a different group
        // and cannot poison the honest one.
        let mut c = GardenContentStore::open(None, 1 << 20).unwrap();
        let other_id = ContentId::of(&other).0;
        keep(&mut c, &other_id, &other, 0);
        let foreign = c.share_pack(&other_id).unwrap();

        let mut reader = GardenContentStore::open(None, 1 << 20).unwrap();
        let (bytes, _) = reader
            .decode(&id, vec![foreign, tampered, honest_b])
            .expect("the honest symbols of two classes still decode");
        assert_eq!(bytes, payload);
        assert!(reader.decode(&id, vec![honest_a]).is_none());

        // A cut for bytes that do not hash to the id is refused before it is
        // made, and a cut of another class is refused before it is kept.
        assert!(GardenContentStore::cut_class(&id, &other, 3, 0, 1 << 20).is_err());
        let wrong_class = GardenContentStore::cut_class(&id, &payload, 3, 2, 1 << 20).unwrap();
        let mut d = GardenContentStore::open(None, 1 << 20).unwrap();
        assert!(d.adopt_share(&id, 1, wrong_class).is_err());
        assert!(!d.holds(&id));
    }

    #[test]
    fn a_whole_object_hands_a_reader_enough_symbols_and_a_class_replaces_an_older_class() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("garden");
        let payload = noisy(20_000);
        let id = ContentId::of(&payload).0;
        let mut whole = GardenContentStore::open(Some(&root), 1 << 20).unwrap();
        whole.put(&payload).unwrap();
        let pack = whole.share_pack(&id).unwrap();
        let mut reader = GardenContentStore::open(None, 1 << 20).unwrap();
        let (bytes, _) = reader
            .decode(&id, vec![pack])
            .expect("k + 2 symbols decode alone");
        assert_eq!(bytes, payload);

        // The holder moves from class 2 to class 0: the new share is written,
        // the old one goes, and the charge follows.
        keep(&mut whole, &id, &payload, 2);
        assert!(!whole.contains(&id), "the whole object goes with the cut");
        let charged = whole.total_bytes();
        keep(&mut whole, &id, &payload, 0);
        assert_eq!(whole.share_class(&id), Some(0));
        // Same symbol count, so about the same charge: the proofs differ by a
        // few bytes where a position has no sibling in the tree.
        assert!(
            whole.total_bytes().abs_diff(charged) < 256,
            "class 0 charges {}, class 2 charged {charged}",
            whole.total_bytes()
        );
        let files: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(files[0].ends_with(".share0"), "{files:?}");

        // Pruning keeps a share the chain names and drops one it does not.
        let mut keep = BTreeSet::new();
        keep.insert(id);
        assert_eq!(whole.prune_unaccounted(&keep), 0);
        assert!(whole.holds(&id));
        assert_eq!(whole.prune_unaccounted(&BTreeSet::new()), 1);
        assert!(!whole.holds(&id));
        assert_eq!(whole.total_bytes(), 0);
    }
}
