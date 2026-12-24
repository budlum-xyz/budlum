use crate::consensus::global_block::GlobalBlockHeader;
use crate::core::account::Account;
use crate::core::address::Address;
use crate::core::block::Block;
use crate::core::transaction::Transaction;
use crate::cross_domain::message::CrossDomainMessage;
use crate::cross_domain::BridgeState;
use crate::domain::{ConsensusDomain, DomainCommitment};
use crate::persistence::traits::{BlockchainStorage, DurableCommitBatch, SeenBlockMap};
use serde::{de::DeserializeOwned, Serialize};
use sled::Db;
use std::path::PathBuf;
use std::str::from_utf8;
use tracing::info;

/// On-disk `ConsensusDomain` shape used appended
/// `pow_parameters`. Bincode is positional, so serde defaults alone cannot
/// Recover an older record that ends before the new field.
#[derive(serde::Deserialize)]
struct LegacyConsensusDomainV1 {
    id: crate::domain::DomainId,
    kind: crate::domain::ConsensusKind,
    status: crate::domain::DomainStatus,
    domain_chain_id: u64,
    operator: Option<Address>,
    operator_bond: u64,
    config_hash: crate::domain::Hash32,
    validator_set_hash: crate::domain::Hash32,
    finality_adapter: String,
    min_confirmations: u64,
    bridge_enabled: bool,
    block_hash_scheme: crate::domain::types::RootScheme,
    state_root_scheme: crate::domain::types::RootScheme,
    tx_root_scheme: crate::domain::types::RootScheme,
    last_committed_height: u64,
    last_committed_hash: crate::domain::Hash32,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DatabaseBackupV1 {
    format_version: u32,
    entries_hash: [u8; 32],
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

fn decode_database_backup(bytes: &[u8]) -> std::io::Result<DatabaseBackupV1> {
    use bincode::Options;

    let limit = u64::try_from(bytes.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "backup length does not fit the decoder limit",
        )
    })?;
    // Match bincode::deserialize's fixed-width format, but reject trailing
    // bytes and never let a declared allocation exceed the supplied input.
    if let Some(count_slice) = bytes.get(36..44) {
        let mut count_bytes = [0u8; 8];
        count_bytes.copy_from_slice(count_slice);
        let declared_entries = u64::from_le_bytes(count_bytes);
        // Each `(Vec<u8>, Vec<u8>)` entry takes at least 16 bytes for its two lengths.
        let tail_bytes = (bytes.len() - 44) as u64;
        if declared_entries.saturating_mul(16) > tail_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "declared backup entry count exceeds input size limit",
            ));
        }
    }
    let backup: DatabaseBackupV1 = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit)
        .deserialize(bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    if backup.format_version != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported backup format {}", backup.format_version),
        ));
    }
    let payload = encode(&backup.entries)?;
    let observed = crate::core::hash::calculate_hash_bytes(&payload);
    if observed != backup.entries_hash {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "backup checksum mismatch",
        ));
    }
    if backup.entries.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "backup contains no database entries",
        ));
    }
    let mut keys: std::collections::HashSet<&[u8]> =
        std::collections::HashSet::with_capacity(backup.entries.len());
    for (key, _) in &backup.entries {
        if !keys.insert(key.as_slice()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "backup contains duplicate database keys",
            ));
        }
    }
    if !keys.iter().any(|key| *key == b"SCHEMA_VERSION") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "backup has no schema version",
        ));
    }
    Ok(backup)
}

impl From<LegacyConsensusDomainV1> for ConsensusDomain {
    fn from(domain: LegacyConsensusDomainV1) -> Self {
        Self {
            id: domain.id,
            kind: domain.kind,
            status: domain.status,
            domain_chain_id: domain.domain_chain_id,
            operator: domain.operator,
            operator_bond: domain.operator_bond,
            config_hash: domain.config_hash,
            validator_set_hash: domain.validator_set_hash,
            finality_adapter: domain.finality_adapter,
            min_confirmations: domain.min_confirmations,
            bridge_enabled: domain.bridge_enabled,
            block_hash_scheme: domain.block_hash_scheme,
            state_root_scheme: domain.state_root_scheme,
            tx_root_scheme: domain.tx_root_scheme,
            last_committed_height: domain.last_committed_height,
            last_committed_hash: domain.last_committed_hash,
            pow_parameters: None,
            // The migrated legacy record had no such field, so which programs
            // this domain permits is unknown. An unknown
            // Allow = no allowance: the list is left empty, and the domain cannot
            // be advanced by zk until a program list is given.
            zk_program_allowlist: Vec::new(),
            plugin_code_hash: None,
            genesis_state_root: [0u8; 32],
        }
    }
}

fn encode<T: Serialize>(value: &T) -> std::io::Result<Vec<u8>> {
    bincode::serialize(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

/// Decode a stored value.
///
/// bincode only. This used to fall back to `serde_json::from_slice` when the
/// bincode decode failed, which gave one stored type two accepted wire
/// formats while [`encode`] only ever writes one of them. Nothing in the tree
/// writes JSON here, so the fallback could only ever succeed on bytes this
/// node did not write: a corrupted page that happens to parse as JSON, or a
/// value placed by something else with access to the database directory.
///
/// A second accepted parser on a path that has a single producer is a
/// type-confusion surface with no upside. A decode failure now stays a decode
/// failure, which is the honest answer for bytes we did not write.
fn decode<T: DeserializeOwned>(value: &[u8]) -> std::io::Result<T> {
    bincode::deserialize(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

#[derive(Debug)]
pub struct Storage {
    db: Db,
    /// Where [`TIP_NOTE`] lies.
    tip_note: PathBuf,
    /// Blocks an earlier run committed and this one did not find.
    lost_blocks: u64,
}

/// The height of the last commit, in a file beside sled's own.
///
/// sled reads its log up to the first record that fails its checksum. After a
/// power cut that record is the unfinished end. When the disk damaged an older
/// one, everything behind it is gone too, and sled says nothing: the store
/// opens with a shorter chain, or with none. The note tells the two apart.
const TIP_NOTE: &str = "tip_height";

impl Clone for Storage {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            tip_note: self.tip_note.clone(),
            lost_blocks: self.lost_blocks,
        }
    }
}

/// The most memory sled's page cache may take in one node.
///
/// Sled's own default is 1 GiB, and it fills: every page a node writes stays
/// resident until the cache reaches it. A holder writes every symbol of its
/// share, so on the B.U.D. nightly each of nine nodes on one runner held
/// about 830 MiB after a 4 GiB upload, the runner swapped, and the holders
/// answered custody pushes too late. A read that misses this cache is served
/// by the operating system's page cache, which gives memory back under
/// pressure; this one does not.
const SLED_CACHE_BYTES: u64 = 256 * 1024 * 1024;

/// Sled's file-lock release is not synchronous with `Db::drop`: the flusher
/// Thread can still hold the lock briefly after the last handle is gone, and
/// `sled::open` reports that contention as an `io::Error` with `kind: Other`
/// (sled wraps the `WouldBlock` detail into its message text). Reopening the
/// Same path immediately after a drop therefore races with the release and
/// Flakes under CI load (observed in the `tur13_5` restore test, 2026-07-18).
/// A small bounded retry absorbs the race; non-contention errors and
/// Persistent contention keep the exact same failure surface as before.
fn sled_open_with_retry<P: AsRef<std::path::Path>>(path: P) -> std::io::Result<Db> {
    const MAX_ATTEMPTS: u32 = 40;
    for attempt in 1..=MAX_ATTEMPTS {
        match sled::Config::new()
            .path(path.as_ref())
            .cache_capacity(SLED_CACHE_BYTES)
            .open()
        {
            Ok(db) => return Ok(db),
            Err(e) => {
                // `sled::open` returns `sled::Error`; normalize through the
                // Existing `From<sled::Error> for io::Error` conversion (the
                // Same one `?` applies at the call sites) before matching.
                let io_err = std::io::Error::from(e);
                let is_lock_contention = io_err.kind() == std::io::ErrorKind::Other
                    && io_err.to_string().contains("could not acquire lock");
                if !is_lock_contention || attempt == MAX_ATTEMPTS {
                    return Err(io_err);
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
    unreachable!("retry loop returns on success, on final attempt, or on non-lock errors")
}

/// Attestations a stored LDF certificate may carry across both lanes.
const LDF_STORAGE_MAX_MEMBERS: usize = 4_096;

/// The key prefix of a persisted verified B.U.D. symbol: then the object,
/// the holder, the segment (big endian) and the symbol index (big endian).
const BUD_SYMBOL_PREFIX: &[u8; 8] = b"BUD_SYM:";
/// Where the object ends in a verified symbol key.
const BUD_SYMBOL_OBJECT_END: usize = BUD_SYMBOL_PREFIX.len() + 32;
/// The length of a verified symbol key.
const BUD_SYMBOL_KEY_LEN: usize = BUD_SYMBOL_OBJECT_END + 32 + 8 + 4;
/// The key prefix of the held-symbol index: one row with an empty value per
/// persisted symbol, under the same object, holder, segment and index as the
/// symbol's own row. The custody duty asks every slot which symbols of its
/// share a node keeps; reading that from the symbol rows loaded every stored
/// symbol's bytes, so a holder of a large object re-read its whole share from
/// disk each slot. The index answers from rows that carry no symbol bytes.
const BUD_ESI_PREFIX: &[u8; 8] = b"BUD_ESI:";
const _: () = assert!(BUD_ESI_PREFIX.len() == BUD_SYMBOL_PREFIX.len());
/// The bridge state as of one height, for the rollback of the next one.
const BRIDGE_CHECKPOINT_PREFIX: &[u8] = b"BRIDGE_STATE_AT:";
/// The height through which stored blocks are headers only.
const BODIES_PRUNED_THROUGH: &[u8] = b"BODIES_PRUNED_THROUGH";
/// Blocks one atomic step of a body prune rewrites.
const BODY_PRUNE_STEP: u64 = 128;
/// Set once the held-symbol index covers every persisted symbol.
const BUD_ESI_INDEX_MARKER: &[u8] = b"BUD_ESI_INDEX_V1";

impl Storage {
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn new(path: &str) -> std::io::Result<Self> {
        let db = sled_open_with_retry(path)?;
        let mut storage = Self::over(db, std::path::Path::new(path));
        storage.apply_migrations()?;
        storage.recover_interrupted_commit()?;
        storage.count_lost_blocks()?;
        storage.drop_unreachable_bridge_checkpoints()?;
        storage.backfill_bud_esi_index()?;
        Ok(storage)
    }

    fn over(db: Db, path: &std::path::Path) -> Self {
        Self {
            db,
            tip_note: path.join(TIP_NOTE),
            lost_blocks: 0,
        }
    }

    /// Compare the tip with the one the last run noted. The blocks left are
    /// sound and the node fetches the others from its peers, so a loss does
    /// not stop the start. It is the disk that needs a look.
    fn count_lost_blocks(&mut self) -> std::io::Result<()> {
        let noted = std::fs::read_to_string(&self.tip_note)
            .ok()
            .and_then(|note| note.parse::<u64>().ok());
        let Some(noted) = noted else {
            return Ok(());
        };
        let held = match self.get_last_hash()? {
            Some(hash) => self.get_block(&hash)?.map(|block| block.index),
            None => None,
        };
        // Heights start at 0, so a tip at `h` stands for `h + 1` blocks.
        let blocks = |tip: Option<u64>| tip.map_or(0, |height| height.saturating_add(1));
        self.lost_blocks = blocks(Some(noted)).saturating_sub(blocks(held));
        if self.lost_blocks > 0 {
            tracing::error!(
                "the database lost its last {} blocks: the last run committed height {noted}, \
                 and it now ends at {}. Records of it no longer read back, so check the disk. \
                 The node fetches the blocks again from its peers",
                self.lost_blocks,
                held.map_or_else(|| "nothing".to_string(), |height| height.to_string()),
            );
        }
        Ok(())
    }

    /// Blocks an earlier run committed and this one did not find, for the
    /// `storage_lost_blocks` gauge.
    #[must_use]
    pub const fn lost_blocks(&self) -> u64 {
        self.lost_blocks
    }

    /// Note `height` as the tip, after its commit is on the disk. The note
    /// itself waits for no disk: one that is old or torn hides a loss and
    /// never reports one that did not happen.
    fn note_tip(&self, height: u64) {
        if let Err(error) = std::fs::write(&self.tip_note, height.to_string()) {
            tracing::warn!("cannot write {}: {error}", self.tip_note.display());
        }
    }

    /// Drop the bridge checkpoints no rollback can reach.
    ///
    /// A rollback restores the state of the height below the interrupted one,
    /// so the tip and its parent are the only two it can ask for. Each commit
    /// used to add one more full copy of the bridge state and nothing removed
    /// the older ones.
    fn drop_unreachable_bridge_checkpoints(&self) -> std::io::Result<()> {
        let tip = match self.get_last_hash()? {
            Some(hash) => self.get_block(&hash)?,
            None => None,
        };
        // Without a tip there is nothing to measure the rows against.
        let Some(tip) = tip else {
            return Ok(());
        };
        let reachable = tip.index.saturating_sub(1)..=tip.index;
        let mut batch = sled::Batch::default();
        for key in self.db.scan_prefix(BRIDGE_CHECKPOINT_PREFIX).keys() {
            let key = key?;
            let height = key
                .strip_prefix(BRIDGE_CHECKPOINT_PREFIX)
                .and_then(|digits| from_utf8(digits).ok())
                .and_then(|digits| digits.parse::<u64>().ok());
            if height.is_some_and(|height| !reachable.contains(&height)) {
                batch.remove(key);
            }
        }
        self.db.apply_batch(batch)?;
        Ok(())
    }

    /// Approximate on-disk size of the sled database, for the
    /// `storage_db_size_bytes` gauge.
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    ///
    /// Sled's own `size_on_disk` walks the file set; it can fail under lock
    /// contention. Callers treat `Err` as "leave the last scrape".
    pub fn size_on_disk(&self) -> std::io::Result<u64> {
        self.db.size_on_disk().map_err(std::io::Error::from)
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub(crate) fn apply_migrations(&self) -> std::io::Result<()> {
        const CURRENT_SCHEMA_VERSION: u64 = 1;
        let current = self.schema_version()?;
        // An older binary must not open a newer database: it would decode
        // rows it does not know, and positional bincode rows decode wrongly
        // without an error.
        if current > CURRENT_SCHEMA_VERSION {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "database schema version {current} is newer than this binary supports \
                     ({CURRENT_SCHEMA_VERSION}); refusing to open"
                ),
            ));
        }
        if current < CURRENT_SCHEMA_VERSION {
            self.db.insert(
                b"SCHEMA_VERSION",
                CURRENT_SCHEMA_VERSION.to_string().as_bytes(),
            )?;
            self.db.flush()?;
        }
        Ok(())
    }

    /// Read the on-disk schema version.
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    ///
    /// A stored value that does not parse used to become `0` through
    /// `unwrap_or(0)`, and `0` is exactly the value that means "fresh
    /// database, run every migration". So a single corrupted byte in this key
    /// did not surface as an error - it silently re-ran `apply_migrations`
    /// against a populated database.
    ///
    /// A missing key still means `0`, because that genuinely is a fresh
    /// database. A key that is present but unreadable is a different fact and
    /// now refuses to boot.
    pub fn schema_version(&self) -> std::io::Result<u64> {
        if let Some(val) = self.db.get(b"SCHEMA_VERSION")? {
            let s = from_utf8(&val)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            s.parse().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "SCHEMA_VERSION is present but unreadable ({s:?}): {e}. \
                         Refusing to boot: treating this as 0 would re-run every \
                         migration against a populated database."
                    ),
                )
            })
        } else {
            Ok(0)
        }
    }

    /// Create an atomic, self-contained database backup.
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    ///
    /// The temporary file is written and synced beside the destination, then
    /// published with a no-clobber hard link only after all bytes are durable.
    /// A crash never presents a partial file as a usable backup and an existing
    /// backup is never replaced. On Unix the verified destination's parent is
    /// also synced before success is returned.
    /// Reads every row twice and accepts the result only when both passes
    /// agree and no durable commit is in flight. sled offers no point in time
    /// iterator, so a commit landing mid-scan would otherwise be copied
    /// half way.
    fn read_consistent_entries(&self) -> std::io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let read = || -> std::io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
            let mut rows = Vec::new();
            for item in self.db.iter() {
                let (key, value) = item?;
                rows.push((key.to_vec(), value.to_vec()));
            }
            Ok(rows)
        };
        let first = read()?;
        if first.iter().any(|(key, _)| key == b"IN_PROGRESS_HEIGHT") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "a durable commit is in progress; snapshot refused",
            ));
        }
        let second = read()?;
        if first != second {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "the database changed during the snapshot scan; retry",
            ));
        }
        Ok(first)
    }

    /// Writes a compressed snapshot of the sled database to `path`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if snapshot serialization or file writing fails.
    pub fn create_snapshot<P: AsRef<std::path::Path>>(&self, path: P) -> std::io::Result<()> {
        use std::io::Write;

        self.db.flush()?;
        let snapshot = self.read_consistent_entries()?;
        let entries_payload = encode(&snapshot)?;
        let backup = DatabaseBackupV1 {
            format_version: 1,
            entries_hash: crate::core::hash::calculate_hash_bytes(&entries_payload),
            entries: snapshot,
        };
        let bytes = encode(&backup)?;
        let path = path.as_ref();
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut partial = path.as_os_str().to_owned();
        partial.push(".partial");
        let partial = std::path::PathBuf::from(partial);
        // Never truncate an existing partial file or follow a pre-existing
        // symlink. A stale partial needs operator inspection before retrying.
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&partial)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        // Publish the complete inode without replacing an existing backup.
        // A timestamp collision therefore keeps the earlier verified bytes.
        if let Err(error) = std::fs::hard_link(&partial, path) {
            let _ = std::fs::remove_file(&partial);
            return Err(error);
        }
        if let Err(error) = Self::verify_snapshot(path) {
            let _ = std::fs::remove_file(path);
            let _ = std::fs::remove_file(&partial);
            return Err(error);
        }
        std::fs::remove_file(&partial)?;
        #[cfg(unix)]
        {
            // File data and directory entries are separate durability steps.
            // Persist the verified link and partial removal before pruning.
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    /// Validate backup framing and key uniqueness without modifying a database.
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn verify_snapshot<P: AsRef<std::path::Path>>(path: P) -> std::io::Result<usize> {
        let bytes = std::fs::read(path)?;
        let backup = decode_database_backup(&bytes)?;
        Ok(backup.entries.len())
    }

    /// Restore an offline backup into a new, empty sled directory and run the
    /// normal migration/integrity checks before reporting success. The target
    /// leaf must be a real directory, not a symbolic link.
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn restore_snapshot<P: AsRef<std::path::Path>, Q: AsRef<std::path::Path>>(
        snapshot_path: P,
        target_db_path: Q,
    ) -> std::io::Result<()> {
        let snapshot_path = snapshot_path.as_ref();
        let target_db_path = target_db_path.as_ref();
        match std::fs::symlink_metadata(target_db_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "restore target {} must not be a symbolic link",
                        target_db_path.display()
                    ),
                ));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotADirectory,
                    format!(
                        "restore target {} is not a directory",
                        target_db_path.display()
                    ),
                ));
            }
            Ok(_) => {
                if std::fs::read_dir(target_db_path)?
                    .next()
                    .transpose()?
                    .is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("restore target {} is not empty", target_db_path.display()),
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let bytes = std::fs::read(snapshot_path)?;
        let backup = decode_database_backup(&bytes)?;
        let entries = backup.entries;
        if let Some(parent) = target_db_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }

        {
            let db = sled_open_with_retry(target_db_path)?;
            for chunk in entries.chunks(10_000) {
                let mut batch = sled::Batch::default();
                for (key, value) in chunk {
                    batch.insert(key.as_slice(), value.as_slice());
                }
                db.apply_batch(batch)?;
            }
            db.flush()?;

            // Run migration/recovery/integrity through this SAME sled handle
            // Instead of dropping it and reopening the path: sled's lock
            // Release is asynchronous with `Db::drop`, so a back-to-back
            // Reopen races with it and flakes (tur13_5, 2026-07-18). The
            // Semantics are unchanged - the checks run on the freshly
            // Restored data exactly as `Storage::new` would run them.
            let restored = Self::over(db, target_db_path);
            restored.apply_migrations()?;
            restored.recover_interrupted_commit()?;
            let errors = restored.check_integrity().map_err(std::io::Error::other)?;
            if !errors.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("restored database failed integrity check: {errors:?}"),
                ));
            }
        }
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn insert_block(&self, block: &Block) -> std::io::Result<()> {
        let key = block.hash.clone();
        let val = encode(block)?;
        let height_key = format!("HEIGHT:{}", block.index);
        let mut batch = sled::Batch::default();
        batch.insert(key.as_bytes(), val.as_slice());
        batch.insert(height_key.as_bytes(), block.hash.as_bytes());
        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn commit_block(&self, block: &Block, state_root: &str) -> std::io::Result<()> {
        let mut batch = sled::Batch::default();

        let block_bytes = encode(block)?;
        batch.insert(block.hash.as_bytes(), block_bytes.as_slice());

        let height_key = format!("HEIGHT:{}", block.index);
        batch.insert(height_key.as_bytes(), block.hash.as_bytes());

        batch.insert(b"LAST", block.hash.as_bytes());

        let state_key = format!("STATE_ROOT:{}", block.index);
        batch.insert(state_key.as_bytes(), state_root.as_bytes());

        batch.insert(b"CANONICAL_HEIGHT", block.index.to_string().as_bytes());

        for tx in &block.transactions {
            let tx_idx_key = format!("TX_IDX:{}", tx.hash);
            batch.insert(tx_idx_key.as_bytes(), block.index.to_string().as_bytes());
        }

        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub(crate) fn recover_interrupted_commit(&self) -> std::io::Result<()> {
        if let Some(height_bytes) = self.db.get(b"IN_PROGRESS_HEIGHT")? {
            let height_str = from_utf8(&height_bytes)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            // A present but unreadable marker is not "height 0": 0 is the
            // value that rolls back genesis and deletes `LAST`,
            // `CANONICAL_HEIGHT` and the bridge state, so a corrupt marker
            // has to stop the open instead of being read as that.
            let height: u64 = height_str.parse().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("IN_PROGRESS_HEIGHT holds {height_str:?}, not a height: {e}"),
                )
            })?;
            tracing::warn!(
                "Interrupted commit detected at height {height}. Initiating rollback..."
            );

            let mut batch = sled::Batch::default();

            // 1. If we wrote block H, clean up transaction indices and the block itself
            if let Some(block) = self.get_block_by_height(height)? {
                for tx in &block.transactions {
                    let tx_idx_key = format!("TX_IDX:{}", tx.hash);
                    batch.remove(tx_idx_key.as_bytes());
                }
                batch.remove(block.hash.as_bytes());
            }

            // 2. Remove block indexes at height H
            let height_key = format!("HEIGHT:{height}");
            batch.remove(height_key.as_bytes());
            batch.remove(format!("STATE_ROOT:{height}").as_bytes());
            batch.remove(format!("FINALITY_CERT:{height}").as_bytes());
            batch.remove(format!("LDF_CERT:{height}").as_bytes());

            // 3. Revert CANONICAL_HEIGHT and LAST hash to H-1
            if height > 0 {
                let prev_height = height - 1;
                let prev_height_key = format!("HEIGHT:{prev_height}");
                if let Some(prev_hash_bytes) = self.db.get(prev_height_key.as_bytes())? {
                    batch.insert(b"LAST", &prev_hash_bytes);
                } else {
                    batch.remove(b"LAST");
                }
                batch.insert(b"CANONICAL_HEIGHT", prev_height.to_string().as_bytes());
            } else {
                batch.remove(b"LAST");
                batch.remove(b"CANONICAL_HEIGHT");
            }

            // 4. Roll bridge state back to the previous durable tip.
            // Durable commits store BRIDGE_STATE_AT:{h}. On interrupt at H we
            // must not leave a newer BRIDGE_STATE than the restored tip (H-1).
            batch.remove(format!("BRIDGE_STATE_AT:{height}").as_bytes());
            if height > 0 {
                let prev = height - 1;
                let prev_key = format!("BRIDGE_STATE_AT:{prev}");
                if let Some(prev_bridge) = self.db.get(prev_key.as_bytes())? {
                    batch.insert(b"BRIDGE_STATE", prev_bridge);
                } else {
                    batch.remove(b"BRIDGE_STATE");
                }
            } else {
                batch.remove(b"BRIDGE_STATE");
            }

            // 5. Remove the IN_PROGRESS_HEIGHT marker
            batch.remove(b"IN_PROGRESS_HEIGHT");

            // Apply rollback batch atomically
            self.db.apply_batch(batch)?;
            self.db.flush()?;
            tracing::info!("Rollback for height {height} completed successfully.");
        }
        Ok(())
    }

    /// Whether a durable commit at `height` needs the `IN_PROGRESS_HEIGHT`
    /// marker.
    ///
    /// The marker lets recovery delete a half written new height. The batch is
    /// atomic, so a commit that replaces a height that already holds a block
    /// leaves either the old rows or the new ones. A marker there would make
    /// recovery delete the old, committed block, drop the tip to `height - 1`
    /// and leave the account rows of `height` behind.
    fn needs_progress_marker(&self, height: u64) -> std::io::Result<bool> {
        let height_key = format!("HEIGHT:{height}");
        Ok(self.db.get(height_key.as_bytes())?.is_none())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn commit_durable_batch(&self, batch: &DurableCommitBatch) -> std::io::Result<()> {
        // Write IN_PROGRESS_HEIGHT marker and flush it
        if self.needs_progress_marker(batch.block.index)? {
            self.db.insert(
                b"IN_PROGRESS_HEIGHT",
                batch.block.index.to_string().as_bytes(),
            )?;
            self.db.flush()?;
        }

        let mut b = sled::Batch::default();
        self.stage_commit(&mut b, batch)?;
        // The marker goes in the same batch that makes the height complete.
        b.remove(b"IN_PROGRESS_HEIGHT");

        // Apply batch atomically and flush
        self.db.apply_batch(b)?;
        self.db.flush()?;
        self.note_tip(batch.block.index);

        Ok(())
    }

    /// Replace the end of the stored chain in one atomic write.
    ///
    /// `orphaned` are the blocks that leave, `adopted` the ones that take
    /// their place below the new tip, and `tip` is the commit of the new tip.
    ///
    /// The rows used to be deleted block by block, each with its own flush,
    /// before the new ones were written. A stop in between left `LAST` naming
    /// a deleted block, and the next start found no chain and began a new one.
    ///
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed. The stored
    /// chain is then the one it was before the call.
    pub fn commit_reorg(
        &self,
        orphaned: &[Block],
        adopted: &[Block],
        tip: &DurableCommitBatch,
    ) -> std::io::Result<()> {
        let mut batch = sled::Batch::default();
        for block in orphaned {
            self.stage_block_removal(&mut batch, block.index)?;
            batch.remove(format!("BRIDGE_STATE_AT:{}", block.index).as_bytes());
        }
        // The removals come first: a row both forks own is written again.
        for block in adopted {
            Self::stage_block(&mut batch, block, &block.state_root)?;
        }
        self.stage_commit(&mut batch, tip)?;
        // A lower tip is noted first: a stop between the two writes would
        // read as a loss otherwise.
        let height = tip.block.index;
        if orphaned.iter().any(|block| block.index > height) {
            self.note_tip(height);
        }
        self.db.apply_batch(batch)?;
        self.db.flush()?;
        self.note_tip(height);
        Ok(())
    }

    /// Stage the rows a block owns: its record, its height index, its state
    /// root and its transaction index.
    fn stage_block(b: &mut sled::Batch, block: &Block, state_root: &str) -> std::io::Result<()> {
        b.insert(block.hash.as_bytes(), encode(block)?);
        let height = block.index.to_string();
        b.insert(format!("HEIGHT:{height}").as_bytes(), block.hash.as_bytes());
        b.insert(
            format!("STATE_ROOT:{height}").as_bytes(),
            state_root.as_bytes(),
        );
        for tx in &block.transactions {
            b.insert(format!("TX_IDX:{}", tx.hash).as_bytes(), height.as_bytes());
        }
        Ok(())
    }

    /// Stage every row a commit writes: the block, the tip markers, the
    /// certificate, the checkpoint headers, the bridge state and the accounts.
    fn stage_commit(&self, b: &mut sled::Batch, batch: &DurableCommitBatch) -> std::io::Result<()> {
        // 1. Block, height mapping, state root and transaction indexes
        Self::stage_block(b, &batch.block, &batch.state_root)?;

        // 2. The tip and its height
        b.insert(b"LAST", batch.block.hash.as_bytes());
        b.insert(
            b"CANONICAL_HEIGHT",
            batch.block.index.to_string().as_bytes(),
        );

        // 3. Finality Certificate
        if let Some(ref cert) = batch.finality_cert {
            let cert_key = format!("FINALITY_CERT:{}", batch.block.index);
            let cert_val = encode(cert)?;
            b.insert(cert_key.as_bytes(), cert_val.as_slice());
        }

        // 4. Global headers
        for header in &batch.global_headers {
            let key = format!("GLOBAL_HEADER:{}", header.global_height);
            let hash_key = format!("GLOBAL_HEADER_HASH:{}", header.calculate_hash());
            let val = encode(header)?;
            b.insert(key.as_bytes(), val.as_slice());
            b.insert(
                hash_key.as_bytes(),
                header.global_height.to_string().as_bytes(),
            );
            b.insert(
                b"LAST_GLOBAL_HEIGHT",
                header.global_height.to_string().as_bytes(),
            );
        }

        // 5. Bridge state. Every durable height gets a snapshot: a commit
        // that carries no new bridge state carries the live one forward, so
        // that a rollback from the next height finds the state that was valid
        // here. Without it, an interrupted commit at H+1 read the missing
        // `BRIDGE_STATE_AT:H` as "no bridge state" and deleted the live
        // `BRIDGE_STATE` that a commit at H had never touched. The snapshot
        // two heights down is out of reach of any rollback and leaves.
        let at = format!("BRIDGE_STATE_AT:{}", batch.block.index);
        if let Some(ref bridge_state) = batch.bridge_state {
            let val = encode(bridge_state)?;
            b.insert(b"BRIDGE_STATE", val.as_slice());
            b.insert(at.as_bytes(), val.as_slice());
        } else if let Some(live) = self.db.get(b"BRIDGE_STATE")? {
            b.insert(at.as_bytes(), live);
        }
        if let Some(unreachable) = batch.block.index.checked_sub(2) {
            b.remove(format!("BRIDGE_STATE_AT:{unreachable}").as_bytes());
        }

        // 6. Accounts: the rows this block changed, and the ones it removed.
        for (pubkey, account) in &batch.accounts {
            let key = format!("ACCT:{pubkey}");
            let val = encode(account)?;
            b.insert(key.as_bytes(), val.as_slice());
        }
        for pubkey in &batch.removed_accounts {
            b.remove(format!("ACCT:{pubkey}").as_bytes());
        }

        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_block(&self, hash: &str) -> std::io::Result<Option<Block>> {
        if let Some(val) = self.db.get(hash)? {
            let block: Block = decode(&val)?;
            Ok(Some(block))
        } else {
            Ok(None)
        }
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_block_by_height(&self, height: u64) -> std::io::Result<Option<Block>> {
        let height_key = format!("HEIGHT:{height}");
        if let Some(hash_bytes) = self.db.get(height_key.as_bytes())? {
            let hash = from_utf8(&hash_bytes)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
                .to_string();
            self.get_block(&hash)
        } else {
            Ok(None)
        }
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_canonical_height(&self) -> std::io::Result<u64> {
        if let Some(val) = self.db.get("CANONICAL_HEIGHT")? {
            let s = from_utf8(&val)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            // Missing means 0; present and unparsable is a different fact and
            // is reported, the same rule `schema_version` follows.
            s.parse().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("CANONICAL_HEIGHT holds {s:?}, not a height: {e}"),
                )
            })
        } else {
            Ok(0)
        }
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    /// Drop the witnesses of the block at `height` and keep its body.
    /// The block hash and the witness root are untouched: neither covers the
    /// witnesses. Returns `false` when there is no such block or it was
    /// already pruned. The caller decides when (`witness_retention::may_prune`).
    ///
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the read, the encode or the write.
    pub fn prune_block_witnesses(&self, height: u64) -> std::io::Result<bool> {
        let marker = format!("WITNESS_PRUNED:{height}");
        if self.db.get(marker.as_bytes())?.is_some() {
            return Ok(false);
        }
        let Some(block) = self.get_block_by_height(height)? else {
            return Ok(false);
        };
        let mut batch = sled::Batch::default();
        batch.insert(block.hash.as_bytes(), encode(&block.without_witnesses())?);
        batch.insert(marker.as_bytes(), &[1u8][..]);
        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(true)
    }

    /// Whether the witnesses of the block at `height` were pruned.
    ///
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the read.
    /// WIRING: called from `Blockchain::validate_candidate_chain` so locally witness-pruned blocks are not rejected during fork-choice replay.
    pub fn is_witness_pruned(&self, height: u64) -> std::io::Result<bool> {
        Ok(self
            .db
            .get(format!("WITNESS_PRUNED:{height}").as_bytes())?
            .is_some())
    }

    /// The height through which block bodies were pruned. `0` is none: the
    /// genesis block is always kept whole.
    ///
    /// # Errors
    ///
    /// The row cannot be read, or holds something else than a height.
    pub fn bodies_pruned_through(&self) -> std::io::Result<u64> {
        let Some(row) = self.db.get(BODIES_PRUNED_THROUGH)? else {
            return Ok(0);
        };
        let text =
            from_utf8(&row).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        text.parse().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("BODIES_PRUNED_THROUGH holds {text:?}, not a height: {e}"),
            )
        })
    }

    /// Drop the bodies of the blocks up to and including `through` and keep
    /// their headers. Returns how many blocks were reduced now.
    ///
    /// The records used to be deleted whole. `load_chain` then found a chain
    /// that does not begin at genesis, and a node that had pruned once never
    /// started again. A header keeps its hash and its place, so the chain
    /// still links back to genesis; what a pruned node gives up is the
    /// transactions, their index rows and the certificates of those heights.
    /// The caller decides how far, and only behind a state snapshot a start
    /// can use.
    ///
    /// The work goes in steps, each one atomic with the height it reached: a
    /// stop in between leaves a shorter pruned range, never half a block.
    ///
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the read, the encode or the write. A
    /// height with no stored block is an error, not something to skip.
    pub fn prune_block_bodies(&self, through: u64) -> std::io::Result<u64> {
        let first = self.bodies_pruned_through()?;
        let mut done = first;
        while done < through {
            let last = done.saturating_add(BODY_PRUNE_STEP).min(through);
            let mut batch = sled::Batch::default();
            for height in done.saturating_add(1)..=last {
                self.stage_body_removal(&mut batch, height)?;
            }
            batch.insert(BODIES_PRUNED_THROUGH, last.to_string().as_bytes());
            self.db.apply_batch(batch)?;
            done = last;
        }
        if done > first {
            self.db.flush()?;
        }
        Ok(done - first)
    }

    /// Stage the rewrite of the block at `height` as its header, and the
    /// removal of the rows that described its body.
    fn stage_body_removal(&self, batch: &mut sled::Batch, height: u64) -> std::io::Result<()> {
        let mut block = self.get_block_by_height(height)?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no block is stored at height {height}, so its body cannot be pruned"),
            )
        })?;
        for tx in &block.transactions {
            if self.get_tx_block_height(&tx.hash)? == Some(height) {
                batch.remove(format!("TX_IDX:{}", tx.hash).as_bytes());
            }
        }
        block.strip_body();
        batch.insert(block.hash.as_bytes(), encode(&block)?);
        batch.remove(format!("LDF_CERT:{height}").as_bytes());
        batch.remove(format!("LANE_ROTATION:{height}").as_bytes());
        batch.remove(format!("WITNESS_PRUNED:{height}").as_bytes());
        Ok(())
    }

    /// Remove every row the block at `height` owns, which leaves a gap: the
    /// tests of the damage reports need one.
    #[cfg(test)]
    fn delete_block(&self, height: u64) -> std::io::Result<()> {
        let mut batch = sled::Batch::default();
        self.stage_block_removal(&mut batch, height)?;
        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(())
    }

    /// Stage the removal of every row the block at `height` owns.
    fn stage_block_removal(&self, batch: &mut sled::Batch, height: u64) -> std::io::Result<()> {
        let key = format!("HEIGHT:{height}");
        let Some(hash_val) = self.db.get(key.as_bytes())? else {
            return Ok(());
        };
        // The index rows of this block go with it. A row that already points
        // at another height was rewritten by a later block and stays.
        let hash = from_utf8(&hash_val)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(block) = self.get_block(hash)? {
            for tx in &block.transactions {
                if self.get_tx_block_height(&tx.hash)? == Some(height) {
                    batch.remove(format!("TX_IDX:{}", tx.hash).as_bytes());
                }
            }
        }
        batch.remove(&hash_val);
        batch.remove(key.as_bytes());
        batch.remove(format!("STATE_ROOT:{height}").as_bytes());
        batch.remove(format!("FINALITY_CERT:{height}").as_bytes());
        batch.remove(format!("LDF_CERT:{height}").as_bytes());
        batch.remove(format!("LANE_ROTATION:{height}").as_bytes());
        batch.remove(format!("WITNESS_PRUNED:{height}").as_bytes());
        Ok(())
    }
    /// Persist a verified LDF certificate under its checkpoint height.
    ///
    /// # Errors
    ///
    /// A certificate for another height, one that does not encode within the
    /// storage bound, or the database error.
    pub fn save_ldf_certificate(
        &self,
        height: u64,
        cert: &crate::consensus::ldf::certificate::LdfCertificate,
    ) -> std::io::Result<()> {
        use crate::consensus::ldf::wire::ldf_certificate_max_bytes;
        if cert.subject.height != height {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "LDF certificate is for another height",
            ));
        }
        let payload = cert
            .to_wire()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if payload.len() > ldf_certificate_max_bytes(LDF_STORAGE_MAX_MEMBERS) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "LDF certificate exceeds storage limit",
            ));
        }
        let key = format!("LDF_CERT:{height}");
        self.db.insert(key.as_bytes(), payload)?;
        self.db.flush()?;
        Ok(())
    }
    /// The stored LDF certificate of `height`, if any.
    ///
    /// # Errors
    ///
    /// A row that does not decode within the bound or names another height.
    pub fn get_ldf_certificate(
        &self,
        height: u64,
    ) -> std::io::Result<Option<crate::consensus::ldf::certificate::LdfCertificate>> {
        let key = format!("LDF_CERT:{height}");
        let Some(val) = self.db.get(key.as_bytes())? else {
            return Ok(None);
        };
        let cert = crate::consensus::ldf::certificate::LdfCertificate::from_wire(
            &val,
            LDF_STORAGE_MAX_MEMBERS,
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if cert.subject.height != height {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stored LDF certificate names another height",
            ));
        }
        Ok(Some(cert))
    }
    /// Remove the stored LDF certificate of `height`.
    ///
    /// # Errors
    ///
    /// The database error.
    pub fn delete_ldf_certificate(&self, height: u64) -> std::io::Result<()> {
        let key = format!("LDF_CERT:{height}");
        self.db.remove(key.as_bytes())?;
        self.db.flush()?;
        Ok(())
    }
    /// Persist a lane set under its root: what the certificates it signed
    /// are checked against by a client that comes later. A set already held is
    /// not written again.
    ///
    /// # Errors
    ///
    /// The set does not encode, or the database error.
    pub fn save_lane_set(
        &self,
        set: &crate::consensus::ldf::lanes::LaneSet,
    ) -> std::io::Result<()> {
        let key = format!("LANE_SET:{}", hex::encode(set.root()));
        if !self.db.contains_key(key.as_bytes())? {
            self.db.insert(key.as_bytes(), encode(set)?)?;
        }
        Ok(())
    }

    /// The stored lane set with this root, if any.
    ///
    /// # Errors
    ///
    /// A row that does not decode or is another set.
    pub fn get_lane_set(
        &self,
        root: &[u8; 32],
    ) -> std::io::Result<Option<crate::consensus::ldf::lanes::LaneSet>> {
        let key = format!("LANE_SET:{}", hex::encode(root));
        let Some(row) = self.db.get(key.as_bytes())? else {
            return Ok(None);
        };
        let set: crate::consensus::ldf::lanes::LaneSet = decode(&row)?;
        if set.root() != *root {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stored lane set has another root",
            ));
        }
        Ok(Some(set))
    }

    /// Persist the next lane sets the checkpoint block at `height` committed.
    ///
    /// # Errors
    ///
    /// The database error.
    pub fn save_lane_rotation(
        &self,
        height: u64,
        rotation: &crate::chain::client_proofs::LaneRotation,
    ) -> std::io::Result<()> {
        let key = format!("LANE_ROTATION:{height}");
        self.db.insert(key.as_bytes(), encode(rotation)?)?;
        Ok(())
    }

    /// The stored rotation of the checkpoint block at `height`, if any. The
    /// caller checks it against the root the block commits.
    ///
    /// # Errors
    ///
    /// A row that does not decode.
    pub fn get_lane_rotation(
        &self,
        height: u64,
    ) -> std::io::Result<Option<crate::chain::client_proofs::LaneRotation>> {
        let key = format!("LANE_ROTATION:{height}");
        self.db
            .get(key.as_bytes())?
            .map(|row| decode(&row))
            .transpose()
    }

    /// Persist the validator set for `epoch`.
    ///
    /// `Blockchain::validator_snapshots` keeps the last 100 epochs in memory
    /// And was never written anywhere. After a restart every historical epoch
    /// Falls through `validator_snapshot_for_epoch` and
    /// `require_validator_snapshot` refuses the whole check, a node that
    /// Restarts can no longer verify any past-epoch certificate or fault
    /// Proof until it has observed 100 fresh epochs.
    ///
    /// Same shape as `save_ldf_certificate`: keyed by epoch, flushed on write.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when the snapshot cannot be encoded,
    /// Written or flushed.
    pub fn save_validator_snapshot(
        &self,
        epoch: u64,
        snapshot: &crate::chain::finality::ValidatorSetSnapshot,
    ) -> std::io::Result<()> {
        let key = format!("VALIDATOR_SNAPSHOT:{epoch}");
        let val = encode(snapshot)?;
        self.db.insert(key.as_bytes(), val)?;
        self.db.flush()?;
        Ok(())
    }

    /// Every persisted validator snapshot, oldest epoch first.
    ///
    /// The caller re-applies its own retention bound, so a database holding
    /// More than the in-memory limit does not silently grow the live map.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when the scan fails or a stored
    /// Snapshot cannot be decoded. Keys whose epoch suffix does not parse are
    /// Skipped rather than failing the whole load.
    pub fn load_validator_snapshots(
        &self,
    ) -> std::io::Result<Vec<(u64, crate::chain::finality::ValidatorSetSnapshot)>> {
        let mut out: Vec<(u64, crate::chain::finality::ValidatorSetSnapshot)> = Vec::new();
        for item in self.db.scan_prefix(b"VALIDATOR_SNAPSHOT:") {
            let (key, val) = item?;
            let key = String::from_utf8_lossy(&key).to_string();
            let Some(epoch) = key
                .rsplit(':')
                .next()
                .and_then(|raw| raw.parse::<u64>().ok())
            else {
                continue;
            };
            let snapshot = decode::<crate::chain::finality::ValidatorSetSnapshot>(&val)?;
            out.push((epoch, snapshot));
        }
        out.sort_by_key(|(epoch, _)| *epoch);
        Ok(out)
    }

    /// Drop a snapshot the caller has evicted from its retention window.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when the removal cannot be flushed.
    pub fn delete_validator_snapshot(&self, epoch: u64) -> std::io::Result<()> {
        let key = format!("VALIDATOR_SNAPSHOT:{epoch}");
        self.db.remove(key.as_bytes())?;
        self.db.flush()?;
        Ok(())
    }

    /// Persists a finalized epoch certificate.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if serialization or database writes fail.
    pub fn save_finality_cert(
        &self,
        height: u64,
        cert: &crate::chain::finality::FinalityCert,
    ) -> std::io::Result<()> {
        let key = format!("FINALITY_CERT:{height}");
        let val = encode(cert)?;
        self.db.insert(key.as_bytes(), val)?;
        self.db.flush()?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_finality_cert(
        &self,
        height: u64,
    ) -> std::io::Result<Option<crate::chain::finality::FinalityCert>> {
        let key = format!("FINALITY_CERT:{height}");
        if let Some(val) = self.db.get(key.as_bytes())? {
            let cert = decode(&val)?;
            Ok(Some(cert))
        } else {
            Ok(None)
        }
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn delete_finality_cert(&self, height: u64) -> std::io::Result<()> {
        let key = format!("FINALITY_CERT:{height}");
        self.db.remove(key.as_bytes())?;
        self.db.flush()?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_canonical_height(&self, height: u64) -> std::io::Result<()> {
        self.db
            .insert("CANONICAL_HEIGHT", height.to_string().as_bytes())?;
        self.db.flush()?;
        Ok(())
    }

    pub(crate) fn save_round_price_sightings(
        &self,
        sightings: &[(String, u128)],
    ) -> std::io::Result<()> {
        let val = encode(&sightings.to_vec())?;
        self.db.insert("ROUND_PRICE_SIGHTINGS", val)?;
        self.db.flush()?;
        Ok(())
    }

    pub(crate) fn load_round_price_sightings(&self) -> std::io::Result<Vec<(String, u128)>> {
        match self.db.get("ROUND_PRICE_SIGHTINGS")? {
            Some(bytes) => decode(&bytes),
            None => Ok(Vec::new()),
        }
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_state_root(&self, height: u64, state_root: &str) -> std::io::Result<()> {
        let key = format!("STATE_ROOT:{height}");
        self.db.insert(key.as_bytes(), state_root.as_bytes())?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_consensus_domain(&self, domain: &ConsensusDomain) -> std::io::Result<()> {
        let key = format!("DOMAIN:{}", domain.id);
        let val = encode(domain)?;
        self.db.insert(key.as_bytes(), val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_consensus_domains(&self) -> std::io::Result<Vec<ConsensusDomain>> {
        let mut domains: Vec<ConsensusDomain> = Vec::new();
        for item in self.db.scan_prefix(b"DOMAIN:") {
            let (_key, val) = item?;
            let domain = decode::<ConsensusDomain>(&val).or_else(|_| {
                bincode::deserialize::<LegacyConsensusDomainV1>(&val)
                    .map(ConsensusDomain::from)
                    .map_err(|error| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
                    })
            })?;
            domains.push(domain);
        }
        domains.sort_by_key(|domain| domain.id);
        Ok(domains)
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_domain_commitment(&self, commitment: &DomainCommitment) -> std::io::Result<()> {
        let key = format!(
            "DOMAIN_COMMITMENT:{}:{}:{}",
            commitment.domain_id, commitment.domain_height, commitment.sequence
        );
        let val = encode(commitment)?;
        self.db.insert(key.as_bytes(), val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_domain_commitment_batch(
        &self,
        commitment: &DomainCommitment,
        domains: &[ConsensusDomain],
    ) -> std::io::Result<()> {
        let commitment_key = format!(
            "DOMAIN_COMMITMENT:{}:{}:{}",
            commitment.domain_id, commitment.domain_height, commitment.sequence
        );
        let commitment_val = encode(commitment)?;
        let mut batch = sled::Batch::default();
        batch.insert(commitment_key.as_bytes(), commitment_val.as_slice());

        for domain in domains {
            let domain_key = format!("DOMAIN:{}", domain.id);
            let domain_val = encode(domain)?;
            batch.insert(domain_key.as_bytes(), domain_val.as_slice());
        }

        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_domain_commitments(&self) -> std::io::Result<Vec<DomainCommitment>> {
        let mut commitments: Vec<DomainCommitment> = Vec::new();
        for item in self.db.scan_prefix(b"DOMAIN_COMMITMENT:") {
            let (_key, val) = item?;
            commitments.push(decode(&val)?);
        }
        commitments.sort_by_key(|commitment| {
            (
                commitment.domain_id,
                commitment.domain_height,
                commitment.sequence,
            )
        });
        Ok(commitments)
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_global_header(&self, header: &GlobalBlockHeader) -> std::io::Result<()> {
        let key = format!("GLOBAL_HEADER:{}", header.global_height);
        let hash_key = format!("GLOBAL_HEADER_HASH:{}", header.calculate_hash());
        let val = encode(header)?;

        let mut batch = sled::Batch::default();
        batch.insert(key.as_bytes(), val.as_slice());
        batch.insert(
            hash_key.as_bytes(),
            header.global_height.to_string().as_bytes(),
        );
        batch.insert(
            b"LAST_GLOBAL_HEIGHT",
            header.global_height.to_string().as_bytes(),
        );
        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    /// Record the state root opening of the checkpoint block that built
    /// global header `global_height`: node-local proof material a
    /// light client checks the header against.
    ///
    /// # Errors
    ///
    /// The store's write error.
    pub fn save_global_header_opening(
        &self,
        global_height: u64,
        body: &[u8; 32],
    ) -> std::io::Result<()> {
        let key = format!("GLOBAL_HEADER_OPENING:{global_height}");
        self.db.insert(key.as_bytes(), body.to_vec())?;
        Ok(())
    }

    /// Every recorded state root opening, by global height. A row that is
    /// not 32 bytes is skipped: the opening is proof material a verifier
    /// rechecks, not state.
    ///
    /// # Errors
    ///
    /// The store's read error.
    pub fn load_global_header_openings(
        &self,
    ) -> std::io::Result<std::collections::BTreeMap<u64, [u8; 32]>> {
        let mut out = std::collections::BTreeMap::new();
        for item in self.db.scan_prefix(b"GLOBAL_HEADER_OPENING:") {
            let (key, val) = item?;
            let Some(height) = std::str::from_utf8(&key)
                .ok()
                .and_then(|k| k.strip_prefix("GLOBAL_HEADER_OPENING:"))
                .and_then(|h| h.parse::<u64>().ok())
            else {
                continue;
            };
            if let Ok(body) = <[u8; 32]>::try_from(val.as_ref()) {
                out.insert(height, body);
            }
        }
        Ok(out)
    }

    /// Loads the stored global block header at `height`, if present.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading or deserializing the header fails.
    pub fn get_global_header(&self, height: u64) -> std::io::Result<Option<GlobalBlockHeader>> {
        let key = format!("GLOBAL_HEADER:{height}");
        if let Some(val) = self.db.get(key.as_bytes())? {
            Ok(Some(decode(&val)?))
        } else {
            Ok(None)
        }
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_global_headers(&self) -> std::io::Result<Vec<GlobalBlockHeader>> {
        let mut headers: Vec<GlobalBlockHeader> = Vec::new();
        for item in self.db.scan_prefix(b"GLOBAL_HEADER:") {
            let (_key, val) = item?;
            headers.push(decode(&val)?);
        }
        headers.sort_by_key(|header| header.global_height);
        Ok(headers)
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_quarantine_ledger(
        &self,
        ledger: &crate::registry::QuarantineLedger,
    ) -> std::io::Result<()> {
        let val = encode(ledger)?;
        self.db.insert(b"QUARANTINE_LEDGER", val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_quarantine_ledger(
        &self,
    ) -> std::io::Result<Option<crate::registry::QuarantineLedger>> {
        if let Some(val) = self.db.get(b"QUARANTINE_LEDGER")? {
            let decoded = decode(&val)?;
            Ok(Some(decoded))
        } else {
            Ok(None)
        }
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_bridge_state(&self, bridge_state: &BridgeState) -> std::io::Result<()> {
        let val = encode(bridge_state)?;
        self.db.insert(b"BRIDGE_STATE", val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_bridge_state(&self) -> std::io::Result<Option<BridgeState>> {
        if let Some(val) = self.db.get(b"BRIDGE_STATE")? {
            // One shape only. Two shorter shapes used to be accepted here
            // and filled in with empty maps: one without the settled queue,
            // one without the replay heights as well. Both maps feed a
            // committed root (`bridge_state_root`, `replay_nonce_root`), so
            // a node that loaded a shorter row committed roots its peers
            // could not reproduce. A row this shape does not decode is
            // reported, not repaired.
            let decoded = decode::<BridgeState>(&val).map_err(|error| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "BRIDGE_STATE row does not decode as the current BridgeState shape; \
                         a row from an older build cannot be loaded without changing the \
                         committed bridge and replay roots, so it is refused: {error}"
                    ),
                )
            })?;
            Ok(Some(decoded))
        } else {
            Ok(None)
        }
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_universal_relayer(
        &self,
        relayer: &crate::cross_domain::relayer::UniversalRelayer,
    ) -> std::io::Result<()> {
        let val = encode(relayer)?;
        self.db.insert(b"UNIVERSAL_RELAYER", val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_universal_relayer(
        &self,
    ) -> std::io::Result<Option<crate::cross_domain::relayer::UniversalRelayer>> {
        if let Some(val) = self.db.get(b"UNIVERSAL_RELAYER")? {
            let decoded = decode(&val)?;
            Ok(Some(decoded))
        } else {
            Ok(None)
        }
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_external_intake(
        &self,
        intake: &crate::cross_domain::external::IntakeState,
    ) -> std::io::Result<()> {
        let val = encode(intake)?;
        self.db.insert(b"EXTERNAL_INTAKE", val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_external_intake(
        &self,
    ) -> std::io::Result<Option<crate::cross_domain::external::IntakeState>> {
        if let Some(val) = self.db.get(b"EXTERNAL_INTAKE")? {
            let decoded = decode(&val)?;
            Ok(Some(decoded))
        } else {
            Ok(None)
        }
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_proof_claim_registry(
        &self,
        registry: &crate::prover::ProofClaimRegistry,
    ) -> std::io::Result<()> {
        let val = encode(registry)?;
        self.db.insert(b"PROOF_CLAIM_REGISTRY", val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_proof_claim_registry(
        &self,
    ) -> std::io::Result<Option<crate::prover::ProofClaimRegistry>> {
        if let Some(val) = self.db.get(b"PROOF_CLAIM_REGISTRY")? {
            let decoded = decode(&val)?;
            Ok(Some(decoded))
        } else {
            Ok(None)
        }
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_cross_domain_message(&self, message: &CrossDomainMessage) -> std::io::Result<()> {
        let key = format!("XDOMAIN_MSG:{}", hex::encode(message.message_id));
        let val = encode(message)?;
        self.db.insert(key.as_bytes(), val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_cross_domain_messages(&self) -> std::io::Result<Vec<CrossDomainMessage>> {
        let mut messages: Vec<CrossDomainMessage> = Vec::new();
        for item in self.db.scan_prefix(b"XDOMAIN_MSG:") {
            let (_key, val) = item?;
            messages.push(decode(&val)?);
        }
        Ok(messages)
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_state_root(&self, height: u64) -> std::io::Result<Option<String>> {
        let key = format!("STATE_ROOT:{height}");
        if let Some(val) = self.db.get(key.as_bytes())? {
            let root = from_utf8(&val)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
                .to_string();
            Ok(Some(root))
        } else {
            Ok(None)
        }
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_last_hash(&self, hash: &str) -> std::io::Result<()> {
        self.db.insert("LAST", hash.as_bytes())?;
        self.db.flush()?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_last_hash(&self) -> std::io::Result<Option<String>> {
        if let Some(val) = self.db.get("LAST")? {
            let hash = from_utf8(&val)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
                .to_string();
            Ok(Some(hash))
        } else {
            Ok(None)
        }
    }
    /// One step of a walk from the tip toward genesis.
    ///
    /// The record found under `key` must carry that hash, and its height must
    /// be exactly one below the block the walk came from. The height rule
    /// makes a `previous_hash` cycle impossible: heights fall at every step,
    /// so the walk ends.
    fn check_walk_step(key: &str, block: &Block, child_index: Option<u64>) -> std::io::Result<()> {
        if block.hash != key {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("record under {key} carries hash {}", block.hash),
            ));
        }
        if let Some(child_index) = child_index {
            if block.index.checked_add(1) != Some(child_index) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "block {child_index} points at a parent at height {}, not one below",
                        block.index
                    ),
                ));
            }
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_chain(&self) -> std::io::Result<Vec<Block>> {
        let mut chain: Vec<Block> = Vec::new();
        let last_hash = self.get_last_hash()?;
        // A store that recorded a height and names no tip is damaged, not new.
        // Read as an empty chain, it made the caller write a new genesis over
        // the blocks it still holds.
        if last_hash.is_none() && self.db.get(b"CANONICAL_HEIGHT")?.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the store has a canonical height but names no tip block",
            ));
        }
        if let Some(mut current_hash) = last_hash {
            // A read error is not the end of the chain. `while let Ok(Some)`
            // ended the walk on `Err` the same way as on `Ok(None)`, so one
            // unreadable record brought the node up on a silently short chain.
            while let Some(block) = self.get_block(&current_hash)? {
                Self::check_walk_step(&current_hash, &block, chain.last().map(|b| b.index))?;
                chain.push(block.clone());
                if block.previous_hash == "0".repeat(64) {
                    break;
                }
                current_hash = block.previous_hash;
            }
            // The first record the walk asks for is the tip's own. Without it
            // the store holds a chain nobody can read, which is not the same
            // as holding none.
            if chain.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("the tip block {current_hash} is named but its record is missing"),
                ));
            }
            // The walk ends at a missing parent. On a pruned node the heights
            // below the oldest kept block are gone too, so that is the end of
            // the kept chain. A height index that still names a parent whose
            // block is gone is damage, and it is not reported as a short chain.
            if let Some(oldest) = chain.last() {
                if oldest.index > 0 && oldest.previous_hash != "0".repeat(64) {
                    let parent_key = format!("HEIGHT:{}", oldest.index - 1);
                    if self.db.get(parent_key.as_bytes())?.is_some() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "block {} is indexed but its record is missing",
                                oldest.index - 1
                            ),
                        ));
                    }
                }
            }
        }
        chain.reverse();
        Ok(chain)
    }
    #[must_use]
    pub const fn db(&self) -> &Db {
        &self.db
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_tx_index(&self, tx_hash: &str, block_height: u64) -> std::io::Result<()> {
        let key = format!("TX_IDX:{tx_hash}");
        self.db
            .insert(key.as_bytes(), block_height.to_string().as_bytes())?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_tx_block_height(&self, tx_hash: &str) -> std::io::Result<Option<u64>> {
        let key = format!("TX_IDX:{tx_hash}");
        if let Some(val) = self.db.get(key.as_bytes())? {
            let s = from_utf8(&val)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            // A value that is not a height is damage, not "no entry": reporting
            // None would hide the corrupt row from every caller.
            s.parse().map(Some).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("tx index row {tx_hash} is not a height: {e}"),
                )
            })
        } else {
            Ok(None)
        }
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_account(&self, pubkey: &Address, account: &Account) -> std::io::Result<()> {
        let key = format!("ACCT:{pubkey}");
        let val = encode(account)?;
        self.db.insert(key.as_bytes(), val)?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_all_accounts(
        &self,
    ) -> std::io::Result<std::collections::HashMap<Address, Account>> {
        let mut accounts = std::collections::HashMap::new();
        for item in self.db.scan_prefix(b"ACCT:") {
            let (key, val) = item?;
            let key_str = from_utf8(&key)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let pubkey_str = key_str.strip_prefix("ACCT:").unwrap_or(key_str);
            let pubkey = Address::from_hex(pubkey_str)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let account: Account = decode(&val)?;
            accounts.insert(pubkey, account);
        }
        Ok(accounts)
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_mempool_tx(&self, tx: &Transaction) -> std::io::Result<()> {
        let key = format!("MEMPOOL:{}", tx.hash);
        let val = encode(tx)?;
        self.db.insert(key.as_bytes(), val)?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn remove_mempool_tx(&self, tx_hash: &str) -> std::io::Result<()> {
        let key = format!("MEMPOOL:{tx_hash}");
        self.db.remove(key.as_bytes())?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_mempool_txs(&self) -> std::io::Result<Vec<Transaction>> {
        let mut txs = Vec::new();
        let mut removed_corrupt = false;
        for item in self.db.scan_prefix(b"MEMPOOL:") {
            let (key, val) = item?;
            match decode::<Transaction>(&val) {
                Ok(tx) => txs.push(tx),
                Err(error) => {
                    tracing::warn!(
                        key = %String::from_utf8_lossy(&key),
                        error = %error,
                        "Dropping corrupt persisted mempool transaction"
                    );
                    self.db.remove(&key)?;
                    removed_corrupt = true;
                }
            }
        }
        if removed_corrupt {
            self.db.flush()?;
        }
        Ok(txs)
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_checkpoint(
        &self,
        checkpoint: &crate::consensus::pos::Checkpoint,
    ) -> std::io::Result<()> {
        let key = format!("CP:{}", checkpoint.block_index);
        let val = encode(checkpoint)?;
        self.db.insert(key.as_bytes(), val)?;
        // Checkpoints gate `is_before_checkpoint`, which decides whether a
        // block may still be reorged. sled only fsyncs on its own schedule
        // (~500ms by default), so without this a crash can lose the most
        // recent checkpoint and let the node accept a reorg it had already
        // ruled out. Consensus-visible state is flushed on write here, as the
        // finality-cert and QC-blob paths already do.
        self.db.flush()?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_checkpoints(&self) -> std::io::Result<Vec<crate::consensus::pos::Checkpoint>> {
        let mut cps = Vec::new();
        for item in self.db.scan_prefix(b"CP:") {
            let (_key, val) = item?;
            let cp: crate::consensus::pos::Checkpoint = decode(&val)?;
            cps.push(cp);
        }
        cps.sort_by_key(|c| c.block_index);
        Ok(cps)
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_seen_block(
        &self,
        header: &crate::core::block::BlockHeader,
        sig: &[u8],
    ) -> std::io::Result<()> {
        // A header with no producer has no key the loader can read back:
        // `load_all_seen_blocks` parses the middle segment as an address and
        // a literal "unknown" there stopped the whole scan. Refused here.
        let producer = header.producer.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "seen block at height {} has no producer; nothing to record it under",
                    header.index
                ),
            )
        })?;
        let key = format!("SEEN:{}:{}", producer, header.index);
        let val = encode(&(header, sig))?;
        self.db.insert(key.as_bytes(), val)?;
        Ok(())
    }
    /// Removes the persisted seen-block records below `min_slot`. The memory
    /// map is pruned the same way. Without this, the records grow without
    /// bound and every start loads all of them.
    ///
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn prune_seen_blocks_below(&self, min_slot: u64) -> std::io::Result<usize> {
        let mut removed = 0usize;
        for item in self.db.scan_prefix(b"SEEN:") {
            let (key, _) = item?;
            let slot = from_utf8(&key)
                .ok()
                .and_then(|k| k.rsplit(':').next())
                .and_then(|s| s.parse::<u64>().ok());
            if slot.is_some_and(|s| s < min_slot) {
                self.db.remove(&key)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_all_seen_blocks(&self) -> std::io::Result<SeenBlockMap> {
        let mut seen = std::collections::HashMap::new();
        let mut removed_corrupt = false;
        for item in self.db.scan_prefix(b"SEEN:") {
            let (key, val) = item?;
            let key_str = from_utf8(&key).unwrap_or("");
            let parts: Vec<&str> = key_str
                .strip_prefix("SEEN:")
                .unwrap_or(key_str)
                .split(':')
                .collect();
            if parts.len() != 2 {
                continue;
            }
            // One unreadable record must not stop the load. A failed load
            // leaves the node with no checkpoints and no seen blocks, which
            // turns off checkpoint enforcement and double-sign detection.
            let parsed: Result<_, String> = (|| {
                let producer = Address::from_hex(parts[0])?;
                let index: u64 = parts[1].parse().map_err(|e| format!("bad height: {e}"))?;
                let data: (crate::core::block::BlockHeader, Vec<u8>) =
                    decode(&val).map_err(|e| e.to_string())?;
                Ok(((producer, index), data))
            })();
            match parsed {
                Ok((entry_key, data)) => {
                    seen.insert(entry_key, data);
                }
                Err(error) => {
                    tracing::warn!(
                        key = %key_str,
                        error = %error,
                        "Dropping corrupt persisted seen-block record"
                    );
                    self.db.remove(&key)?;
                    removed_corrupt = true;
                }
            }
        }
        if removed_corrupt {
            self.db.flush()?;
        }
        Ok(seen)
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn flush_batch(&self) -> std::io::Result<usize> {
        Ok(self.db.flush()?)
    }

    /// # Errors
    ///
    /// Propagates `String` from the step that failed; its variants name the refused conditions.
    pub fn check_integrity(&self) -> Result<Vec<String>, String> {
        let mut errors = Vec::new();
        // The audit reads up to the higher of the tip and the canonical
        // height. The canonical height alone is not enough: an older build
        // also wrote the finalized height there, and a repair left it at 0,
        // so the audit passed without reading a single block above it.
        let mut height = self.get_canonical_height().map_err(|e| e.to_string())?;
        if let Some(last_hash) = self.get_last_hash().map_err(|e| e.to_string())? {
            match self.get_block(&last_hash) {
                Ok(Some(tip)) => {
                    height = height.max(tip.index);
                    if !matches!(
                        self.get_block_by_height(tip.index),
                        Ok(Some(indexed)) if indexed.hash == last_hash
                    ) {
                        errors.push(format!(
                            "Tip {last_hash}: height {} does not lead back to it",
                            tip.index
                        ));
                    }
                }
                Ok(None) => errors.push(format!("Tip {last_hash}: record is missing")),
                Err(e) => errors.push(format!("Tip {last_hash}: read error: {e}")),
            }
        }

        info!("Starting integrity audit up to height {height}");

        let mut prev_hash = "0".repeat(64);
        // A pruned node has deleted a prefix of the chain. Heights before the
        // first stored block are that prefix and are not damage; a gap after
        // it still is.
        let mut seen_block = false;
        for i in 0..=height {
            let block_res = self.get_block_by_height(i);
            match block_res {
                Ok(None) if !seen_block => {
                    continue;
                }
                Ok(Some(block)) => {
                    if !seen_block {
                        seen_block = true;
                        prev_hash.clone_from(&block.previous_hash);
                    }
                    let calc_hash = block.calculate_hash();
                    if block.hash != calc_hash {
                        errors.push(format!(
                            "Block {}: hash mismatch (stored: {}, calc: {})",
                            i, block.hash, calc_hash
                        ));
                    }

                    if i > 0 && block.previous_hash != prev_hash {
                        errors.push(format!(
                            "Block {}: linkage error (expected prev: {}, got: {})",
                            i, prev_hash, block.previous_hash
                        ));
                    }

                    prev_hash = block.hash.clone();
                }
                Ok(None) => {
                    errors.push(format!("Block {i}: missing in index"));
                }
                Err(e) => {
                    errors.push(format!("Block {i}: read error: {e}"));
                }
            }
        }

        Ok(errors)
    }

    /// # Errors
    ///
    /// Propagates `String` from the step that failed; its variants name the refused conditions.
    ///
    /// The rows are written in one batch after the whole walk succeeded, so a
    /// chain with a gap leaves the indexes as they were. The canonical height
    /// is the tip's: it used to be set to 0 when the walk reached genesis,
    /// after which `--check-db` audited one block and reported success.
    pub fn repair_index(&self) -> Result<(), String> {
        tracing::info!("Starting database index repair...");
        let last_hash = match self.get_last_hash() {
            Ok(Some(h)) => h,
            _ => return Err("Cannot repair: No tip found in DB".into()),
        };

        let mut rows = sled::Batch::default();
        let mut current_hash = last_hash;
        let mut count = 0;
        let mut child_index: Option<u64> = None;
        loop {
            let block = self
                .get_block(&current_hash)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Cannot repair: block {current_hash} is missing"))?;
            Self::check_walk_step(&current_hash, &block, child_index)
                .map_err(|e| format!("Cannot repair: {e}"))?;
            if child_index.is_none() {
                rows.insert(b"CANONICAL_HEIGHT", block.index.to_string().as_bytes());
                self.stage_rows_above_tip_removal(&mut rows, block.index)
                    .map_err(|e| e.to_string())?;
            }
            child_index = Some(block.index);
            let height = block.index.to_string();
            rows.insert(format!("HEIGHT:{height}").as_bytes(), block.hash.as_bytes());
            rows.insert(
                format!("STATE_ROOT:{height}").as_bytes(),
                block.state_root.as_bytes(),
            );
            for tx in &block.transactions {
                rows.insert(format!("TX_IDX:{}", tx.hash).as_bytes(), height.as_bytes());
            }

            count += 1;
            if block.previous_hash == "0".repeat(64) || block.previous_hash.is_empty() {
                break;
            }
            current_hash = block.previous_hash;
        }
        self.db.apply_batch(rows).map_err(|e| e.to_string())?;
        // The caller may leave through `std::process::exit`, which runs no
        // destructor: without this flush the repair could stay in memory.
        self.db.flush().map_err(|e| e.to_string())?;
        tracing::info!("Repair complete. Re-indexed {count} blocks");
        Ok(())
    }

    /// Stage the removal of height rows above the tip. Such a row names a
    /// block of a fork this store left, and a lookup by height would answer
    /// with it.
    fn stage_rows_above_tip_removal(
        &self,
        rows: &mut sled::Batch,
        tip_index: u64,
    ) -> std::io::Result<()> {
        for prefix in [&b"HEIGHT:"[..], &b"STATE_ROOT:"[..]] {
            for key in self.db.scan_prefix(prefix).keys() {
                let key = key?;
                let height = key
                    .strip_prefix(prefix)
                    .and_then(|digits| from_utf8(digits).ok())
                    .and_then(|digits| digits.parse::<u64>().ok());
                if height.is_some_and(|height| height > tip_index) {
                    rows.remove(key);
                }
            }
        }
        Ok(())
    }

    const fn bud_symbol_object_prefix(object: &[u8; 32]) -> [u8; BUD_SYMBOL_OBJECT_END] {
        let mut prefix = [0u8; BUD_SYMBOL_OBJECT_END];
        let (tag, rest) = prefix.split_at_mut(BUD_SYMBOL_PREFIX.len());
        tag.copy_from_slice(BUD_SYMBOL_PREFIX);
        rest.copy_from_slice(object);
        prefix
    }

    fn bud_symbol_key(
        object: &[u8; 32],
        holder: &[u8; 32],
        segment: u64,
        esi: u32,
    ) -> [u8; BUD_SYMBOL_KEY_LEN] {
        let mut key = [0u8; BUD_SYMBOL_KEY_LEN];
        let parts: [&[u8]; 5] = [
            BUD_SYMBOL_PREFIX,
            object,
            holder,
            &segment.to_be_bytes(),
            &esi.to_be_bytes(),
        ];
        let mut at = 0;
        for part in parts {
            let end = at + part.len();
            key[at..end].copy_from_slice(part);
            at = end;
        }
        key
    }

    /// The held-symbol index row of a symbol key: the same key under
    /// [`BUD_ESI_PREFIX`].
    fn bud_esi_key(symbol_key: &[u8]) -> Vec<u8> {
        let mut key = symbol_key.to_vec();
        if let Some(tag) = key.get_mut(..BUD_ESI_PREFIX.len()) {
            tag.copy_from_slice(BUD_ESI_PREFIX);
        }
        key
    }

    /// Build the held-symbol index once for a database written before it
    /// existed, so a node that restarts on such a database still knows which
    /// symbols it keeps. Runs one full pass over the symbol keys, then marks
    /// the index complete; later opens skip it.
    fn backfill_bud_esi_index(&self) -> std::io::Result<()> {
        if self.db.get(BUD_ESI_INDEX_MARKER)?.is_some() {
            return Ok(());
        }
        let mut batch = sled::Batch::default();
        for row in self.db.scan_prefix(BUD_SYMBOL_PREFIX) {
            let (key, _) = row?;
            batch.insert(Self::bud_esi_key(&key), sled::IVec::default());
        }
        batch.insert(BUD_ESI_INDEX_MARKER, sled::IVec::default());
        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(())
    }

    /// Persist B.U.D. verified symbol items (`VerifiedSymbolItem`) atomically under
    /// `(object, holder, segment, esi)` for node-local retrieval across restarts.
    ///
    /// # Errors
    ///
    /// Propagates serialization or `sled` batch persistence failures.
    pub fn put_bud_verified_symbols(
        &self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        items: &[crate::bud::symbol_protocol::VerifiedSymbolItem],
    ) -> std::io::Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let mut batch = sled::Batch::default();
        for item in items {
            let key = Self::bud_symbol_key(object, holder, segment, item.symbol.esi);
            let encoded = encode(item)?;
            batch.insert(Self::bud_esi_key(&key), sled::IVec::default());
            batch.insert(key.as_slice(), encoded);
        }
        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(())
    }

    /// Load up to `count` (`<= MAX_SYMBOLS_PER_REQUEST`) stored `VerifiedSymbolItem` records
    /// for `(holder, object, segment)` starting at `first_esi` in ascending ESI order.
    /// Callers must re-verify proofs against live consensus `BudRegistry` state before serving.
    ///
    /// # Errors
    ///
    /// Refuses corrupted/un-decodable entries or `sled` I/O errors.
    pub fn get_bud_verified_symbols(
        &self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> std::io::Result<Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>> {
        let capped = count.min(crate::bud::symbol_protocol::MAX_SYMBOLS_PER_REQUEST);
        if capped == 0 {
            return Ok(Vec::new());
        }
        let last_inclusive = first_esi.saturating_add(capped - 1);
        let start = Self::bud_symbol_key(object, holder, segment, first_esi);
        let end = Self::bud_symbol_key(object, holder, segment, last_inclusive);
        let mut out = Vec::new();
        for row in self.db.range(start.as_slice()..=end.as_slice()) {
            let (_key, val) = row?;
            let item: crate::bud::symbol_protocol::VerifiedSymbolItem = decode(&val)?;
            out.push(item);
        }
        Ok(out)
    }

    /// The ESIs of `first_esi ..= last_esi` stored for `(holder, object,
    /// segment)`, read from the held-symbol index: no symbol row is read, so
    /// no item is loaded, decoded or checked.
    /// For a node asking which symbols of its own share it keeps; anything
    /// served to a reader goes through [`Self::get_bud_verified_symbols`]
    /// and is verified again.
    ///
    /// # Errors
    ///
    /// `sled` I/O errors.
    pub fn bud_symbol_esis(
        &self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        first_esi: u32,
        last_esi: u32,
    ) -> std::io::Result<Vec<u32>> {
        if last_esi < first_esi {
            return Ok(Vec::new());
        }
        let start = Self::bud_esi_key(&Self::bud_symbol_key(object, holder, segment, first_esi));
        let end = Self::bud_esi_key(&Self::bud_symbol_key(object, holder, segment, last_esi));
        let mut out = Vec::new();
        for row in self.db.range(start.as_slice()..=end.as_slice()) {
            let (key, _) = row?;
            let tail: [u8; 4] = key
                .get(BUD_SYMBOL_KEY_LEN - 4..BUD_SYMBOL_KEY_LEN)
                .and_then(|t| t.try_into().ok())
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "B.U.D. symbol key of the wrong length",
                    )
                })?;
            out.push(u32::from_be_bytes(tail));
        }
        Ok(out)
    }

    /// Delete all locally persisted B.U.D. symbols for `object` (for example after
    /// tombstone/expiry cleanup) and return the number of keys removed.
    ///
    /// # Errors
    ///
    /// Propagates `sled` scan/batch removal failures.
    pub fn delete_bud_object_symbols(&self, object: &[u8; 32]) -> std::io::Result<usize> {
        let prefix = Self::bud_symbol_object_prefix(object);
        let mut batch = sled::Batch::default();
        let mut deleted = 0usize;
        for row in self.db.scan_prefix(prefix) {
            let (key, _) = row?;
            batch.remove(Self::bud_esi_key(&key));
            batch.remove(key);
            deleted = deleted.saturating_add(1);
        }
        if deleted > 0 {
            self.db.apply_batch(batch)?;
            self.db.flush()?;
        }
        Ok(deleted)
    }

    /// Return distinct B.U.D. object keys with locally persisted symbols
    /// in `sled` in `O(distinct_objects)` time via `get_gt` key skips.
    ///
    /// # Errors
    ///
    /// Propagates `sled` I/O errors.
    pub fn list_bud_symbol_objects(&self) -> std::io::Result<Vec<[u8; 32]>> {
        let mut next_start = BUD_SYMBOL_PREFIX.to_vec();
        let mut out = Vec::new();
        while let Some((k, _)) = self.db.get_gt(&next_start)? {
            let Some(object) = k
                .strip_prefix(BUD_SYMBOL_PREFIX.as_slice())
                .and_then(|rest| rest.first_chunk::<32>())
            else {
                break;
            };
            let obj = *object;
            out.push(obj);
            let mut end_prefix = Self::bud_symbol_object_prefix(&obj).to_vec();
            end_prefix.extend_from_slice(&[0xffu8; BUD_SYMBOL_KEY_LEN - BUD_SYMBOL_OBJECT_END]);
            next_start = end_prefix;
        }
        Ok(out)
    }
}

impl BlockchainStorage for Storage {
    fn insert_block(&self, block: &Block) -> std::io::Result<()> {
        Self::insert_block(self, block)
    }

    fn commit_block(&self, block: &Block, state_root: &str) -> std::io::Result<()> {
        Self::commit_block(self, block, state_root)
    }

    fn get_block(&self, hash: &str) -> std::io::Result<Option<Block>> {
        Self::get_block(self, hash)
    }

    fn get_block_by_height(&self, height: u64) -> std::io::Result<Option<Block>> {
        Self::get_block_by_height(self, height)
    }

    fn get_canonical_height(&self) -> std::io::Result<u64> {
        Self::get_canonical_height(self)
    }

    fn save_canonical_height(&self, height: u64) -> std::io::Result<()> {
        Self::save_canonical_height(self, height)
    }

    fn save_state_root(&self, height: u64, state_root: &str) -> std::io::Result<()> {
        Self::save_state_root(self, height, state_root)
    }

    fn get_state_root(&self, height: u64) -> std::io::Result<Option<String>> {
        Self::get_state_root(self, height)
    }

    fn save_last_hash(&self, hash: &str) -> std::io::Result<()> {
        Self::save_last_hash(self, hash)
    }

    fn get_last_hash(&self) -> std::io::Result<Option<String>> {
        Self::get_last_hash(self)
    }

    fn load_chain(&self) -> std::io::Result<Vec<Block>> {
        Self::load_chain(self)
    }

    fn save_ldf_certificate(
        &self,
        height: u64,
        cert: &crate::consensus::ldf::certificate::LdfCertificate,
    ) -> std::io::Result<()> {
        Self::save_ldf_certificate(self, height, cert)
    }

    fn get_ldf_certificate(
        &self,
        height: u64,
    ) -> std::io::Result<Option<crate::consensus::ldf::certificate::LdfCertificate>> {
        Self::get_ldf_certificate(self, height)
    }

    fn delete_ldf_certificate(&self, height: u64) -> std::io::Result<()> {
        Self::delete_ldf_certificate(self, height)
    }

    fn save_finality_cert(
        &self,
        height: u64,
        cert: &crate::chain::finality::FinalityCert,
    ) -> std::io::Result<()> {
        Self::save_finality_cert(self, height, cert)
    }

    fn get_finality_cert(
        &self,
        height: u64,
    ) -> std::io::Result<Option<crate::chain::finality::FinalityCert>> {
        Self::get_finality_cert(self, height)
    }

    fn delete_finality_cert(&self, height: u64) -> std::io::Result<()> {
        Self::delete_finality_cert(self, height)
    }

    fn save_consensus_domain(&self, domain: &ConsensusDomain) -> std::io::Result<()> {
        Self::save_consensus_domain(self, domain)
    }

    fn load_consensus_domains(&self) -> std::io::Result<Vec<ConsensusDomain>> {
        Self::load_consensus_domains(self)
    }

    fn save_domain_commitment(&self, commitment: &DomainCommitment) -> std::io::Result<()> {
        Self::save_domain_commitment(self, commitment)
    }

    fn save_domain_commitment_batch(
        &self,
        commitment: &DomainCommitment,
        domains: &[ConsensusDomain],
    ) -> std::io::Result<()> {
        Self::save_domain_commitment_batch(self, commitment, domains)
    }

    fn load_domain_commitments(&self) -> std::io::Result<Vec<DomainCommitment>> {
        Self::load_domain_commitments(self)
    }

    fn save_global_header(&self, header: &GlobalBlockHeader) -> std::io::Result<()> {
        Self::save_global_header(self, header)
    }

    fn get_global_header(&self, height: u64) -> std::io::Result<Option<GlobalBlockHeader>> {
        Self::get_global_header(self, height)
    }

    fn load_global_headers(&self) -> std::io::Result<Vec<GlobalBlockHeader>> {
        Self::load_global_headers(self)
    }

    fn prune_global_headers_from(&self, from_height: u64) -> std::io::Result<()> {
        let mut batch = sled::Batch::default();
        let mut removed_any = false;
        let mut max_kept: Option<u64> = None;
        for item in self.db.scan_prefix(b"GLOBAL_HEADER:") {
            let (key, val) = item?;
            let header: GlobalBlockHeader = decode(&val)?;
            if header.global_height >= from_height {
                let hash_key = format!("GLOBAL_HEADER_HASH:{}", header.calculate_hash());
                batch.remove(key.as_ref());
                batch.remove(hash_key.as_bytes());
                removed_any = true;
            } else {
                max_kept =
                    Some(max_kept.map_or(header.global_height, |m| m.max(header.global_height)));
            }
        }
        if removed_any {
            match max_kept {
                Some(h) => batch.insert(b"LAST_GLOBAL_HEIGHT", h.to_string().as_bytes()),
                None => batch.remove(b"LAST_GLOBAL_HEIGHT"),
            }
            self.db.apply_batch(batch)?;
            self.db.flush()?;
        }
        Ok(())
    }

    fn save_bridge_state(&self, bridge_state: &BridgeState) -> std::io::Result<()> {
        Self::save_bridge_state(self, bridge_state)
    }

    fn load_bridge_state(&self) -> std::io::Result<Option<BridgeState>> {
        Self::load_bridge_state(self)
    }

    fn save_universal_relayer(
        &self,
        relayer: &crate::cross_domain::relayer::UniversalRelayer,
    ) -> std::io::Result<()> {
        Self::save_universal_relayer(self, relayer)
    }

    fn load_universal_relayer(
        &self,
    ) -> std::io::Result<Option<crate::cross_domain::relayer::UniversalRelayer>> {
        Self::load_universal_relayer(self)
    }

    fn save_proof_claim_registry(
        &self,
        registry: &crate::prover::ProofClaimRegistry,
    ) -> std::io::Result<()> {
        Self::save_proof_claim_registry(self, registry)
    }

    fn load_proof_claim_registry(
        &self,
    ) -> std::io::Result<Option<crate::prover::ProofClaimRegistry>> {
        Self::load_proof_claim_registry(self)
    }

    fn save_quarantine_ledger(
        &self,
        ledger: &crate::registry::QuarantineLedger,
    ) -> std::io::Result<()> {
        Self::save_quarantine_ledger(self, ledger)
    }

    fn save_external_intake(
        &self,
        intake: &crate::cross_domain::external::IntakeState,
    ) -> std::io::Result<()> {
        Self::save_external_intake(self, intake)
    }

    fn load_external_intake(
        &self,
    ) -> std::io::Result<Option<crate::cross_domain::external::IntakeState>> {
        Self::load_external_intake(self)
    }

    fn load_quarantine_ledger(&self) -> std::io::Result<Option<crate::registry::QuarantineLedger>> {
        Self::load_quarantine_ledger(self)
    }

    fn save_cross_domain_message(&self, message: &CrossDomainMessage) -> std::io::Result<()> {
        Self::save_cross_domain_message(self, message)
    }

    fn load_cross_domain_messages(&self) -> std::io::Result<Vec<CrossDomainMessage>> {
        Self::load_cross_domain_messages(self)
    }

    fn save_tx_index(&self, tx_hash: &str, block_height: u64) -> std::io::Result<()> {
        Self::save_tx_index(self, tx_hash, block_height)
    }

    fn get_tx_block_height(&self, tx_hash: &str) -> std::io::Result<Option<u64>> {
        Self::get_tx_block_height(self, tx_hash)
    }

    fn save_account(&self, pubkey: &Address, account: &Account) -> std::io::Result<()> {
        Self::save_account(self, pubkey, account)
    }

    fn load_all_accounts(&self) -> std::io::Result<std::collections::HashMap<Address, Account>> {
        Self::load_all_accounts(self)
    }

    fn save_mempool_tx(&self, tx: &Transaction) -> std::io::Result<()> {
        Self::save_mempool_tx(self, tx)
    }

    fn remove_mempool_tx(&self, tx_hash: &str) -> std::io::Result<()> {
        Self::remove_mempool_tx(self, tx_hash)
    }

    fn load_mempool_txs(&self) -> std::io::Result<Vec<Transaction>> {
        Self::load_mempool_txs(self)
    }

    fn save_checkpoint(
        &self,
        checkpoint: &crate::consensus::pos::Checkpoint,
    ) -> std::io::Result<()> {
        Self::save_checkpoint(self, checkpoint)
    }

    fn load_checkpoints(&self) -> std::io::Result<Vec<crate::consensus::pos::Checkpoint>> {
        Self::load_checkpoints(self)
    }

    fn save_seen_block(
        &self,
        header: &crate::core::block::BlockHeader,
        sig: &[u8],
    ) -> std::io::Result<()> {
        Self::save_seen_block(self, header, sig)
    }

    fn load_all_seen_blocks(&self) -> std::io::Result<SeenBlockMap> {
        Self::load_all_seen_blocks(self)
    }

    fn flush_batch(&self) -> std::io::Result<usize> {
        Self::flush_batch(self)
    }

    fn commit_durable_batch(&self, batch: &DurableCommitBatch) -> std::io::Result<()> {
        Self::commit_durable_batch(self, batch)
    }
}

/// The party store lives in the node's database under `BUD_PARTY:`; the
/// store writes every key with that prefix itself.
impl crate::bud::party::store::PartyKv for Storage {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.db.get(key).ok().flatten().map(|v| v.to_vec())
    }
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), crate::bud::party::PartyError> {
        self.db
            .insert(key, value)
            .map(|_| ())
            .map_err(|_| crate::bud::party::PartyError::Store("database write"))
    }
    fn delete(&mut self, key: &[u8]) -> Result<(), crate::bud::party::PartyError> {
        self.db
            .remove(key)
            .map(|_| ())
            .map_err(|_| crate::bud::party::PartyError::Store("database write"))
    }
    fn keys(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.db
            .scan_prefix(prefix)
            .keys()
            .filter_map(Result::ok)
            .map(|k| k.to_vec())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::account::Account;
    use crate::core::address::Address;
    use crate::core::block::Block;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use tempfile::tempdir;

    /// A member without a next or a standby key is the common one. Its optional
    /// keys were left out of the row, a row says nothing about what it leaves
    /// out, and no set with such a member could be read back: after a restart a
    /// node had no proof for a client that trusts an earlier set.
    #[test]
    fn a_lane_set_reads_back_with_and_without_the_optional_keys() {
        use crate::consensus::ldf::certificate::tests::lanes;
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let bare = lanes(3).b;
        let next = bare.members.values().next().unwrap().key.clone();
        for (with_next, with_standby) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let mut set = bare.clone();
            for member in set.members.values_mut() {
                member.next = with_next.then(|| next.clone());
                member.standby = with_standby.then(|| next.clone());
            }
            storage.save_lane_set(&set).unwrap();
            assert_eq!(storage.get_lane_set(&set.root()).unwrap(), Some(set));
        }
        assert_eq!(storage.get_lane_set(&[7; 32]).unwrap(), None);
    }

    #[test]
    fn the_party_store_keeps_its_sessions_across_a_restart() {
        use crate::bud::party::session::{PartyKind, PartySession, SessionSecret};
        use crate::bud::party::store::{PartyKv, PartyStore, PARTY_PREFIX};
        use crate::bud::party::PeerDirectory;
        struct All;
        impl PeerDirectory for All {
            fn peer_key(&self, a: &[u8; 32]) -> Option<[u8; 32]> {
                Some(*a)
            }
        }
        let dir = tempdir().unwrap();
        let path = dir.path().join("db");
        let (me, other) = ([1u8; 32], [2u8; 32]);
        let session = PartySession::new(vec![me, other], [9; 32], PartyKind::Message, 8, &All)
            .expect("session");
        let secret = SessionSecret::from_bytes([7; 32]);
        {
            let storage = Storage::new(path.to_str().unwrap()).unwrap();
            let mut store = PartyStore::new(storage, me, [5; 32], 1 << 20);
            store.open(&session, &me, Some(&secret)).unwrap();
            store
                .send(
                    session.id(),
                    b"kept",
                    crate::bud::party::chain::LinkCodec::Raw,
                    [0; crate::bud::seal::SEAL_SALT_LEN],
                )
                .unwrap();
            store.kv().db().flush().unwrap();
        }
        let storage = Storage::new(path.to_str().unwrap()).unwrap();
        assert!(storage
            .keys(PARTY_PREFIX)
            .iter()
            .all(|k| k.starts_with(PARTY_PREFIX)));
        let store = PartyStore::new(storage, me, [5; 32], 1 << 20);
        assert_eq!(store.sessions(), vec![*session.id()]);
        assert_eq!(store.head(session.id(), &me).unwrap().objects, 1);
        assert_eq!(store.secret(session.id()).unwrap().as_bytes(), &[7; 32]);
        assert_eq!(store.pending(&other), vec![(*session.id(), 0)]);
    }

    #[test]
    fn ldf_certificate_storage_round_trips_and_refuses_another_height() {
        use crate::consensus::ldf::certificate::tests::{certify, lanes, subject};
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let mut l = lanes(3);
        let s = subject(&l, 10, 7);
        let cert = certify(&mut l, s, 3, 3);
        assert!(storage.save_ldf_certificate(20, &cert).is_err());
        storage.save_ldf_certificate(10, &cert).unwrap();
        assert_eq!(storage.get_ldf_certificate(10).unwrap(), Some(cert));
        assert_eq!(storage.get_ldf_certificate(20).unwrap(), None);
        // A row moved under another height key is refused on read.
        let row = storage.db().get(b"LDF_CERT:10").unwrap().unwrap();
        storage.db().insert(b"LDF_CERT:20", row).unwrap();
        assert!(storage.get_ldf_certificate(20).is_err());
        // A corrupted row is refused on read.
        storage
            .db()
            .insert(b"LDF_CERT:10", &b"garbage"[..])
            .unwrap();
        assert!(storage.get_ldf_certificate(10).is_err());
        storage.delete_ldf_certificate(10).unwrap();
        assert_eq!(storage.get_ldf_certificate(10).unwrap(), None);
    }

    #[test]
    fn snapshot_is_refused_while_a_commit_is_in_flight() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().join("db").to_str().unwrap()).unwrap();
        let out = dir.path().join("backup.bin");
        storage.create_snapshot(&out).expect("quiet db snapshots");
        storage.db().insert(b"IN_PROGRESS_HEIGHT", b"5").unwrap();
        let err = storage
            .create_snapshot(dir.path().join("b2.bin"))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    }

    // Sled uses libc::getrlimit, which Miri cannot execute. The normal CI
    // storage tests exercise this regression instead.
    #[cfg(not(miri))]
    #[test]
    fn snapshot_refuses_existing_partial_without_overwriting_it() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().join("db").to_str().unwrap()).unwrap();
        let backup = dir.path().join("backup.bin");
        let partial = dir.path().join("backup.bin.partial");
        std::fs::write(&backup, b"existing backup").unwrap();
        std::fs::write(&partial, b"existing partial").unwrap();

        let error = storage.create_snapshot(&backup).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&partial).unwrap(), b"existing partial");
        assert_eq!(std::fs::read(&backup).unwrap(), b"existing backup");

        #[cfg(unix)]
        {
            std::fs::remove_file(&partial).unwrap();
            let target = dir.path().join("target");
            std::fs::write(&target, b"protected target").unwrap();
            std::os::unix::fs::symlink(&target, &partial).unwrap();
            let error = storage.create_snapshot(&backup).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(std::fs::read(&target).unwrap(), b"protected target");
            assert_eq!(std::fs::read(&backup).unwrap(), b"existing backup");
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn snapshot_never_replaces_an_existing_backup() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().join("db").to_str().unwrap()).unwrap();
        let backup = dir.path().join("backup.bin");
        let partial = dir.path().join("backup.bin.partial");
        std::fs::write(&backup, b"earlier verified backup").unwrap();

        let error = storage.create_snapshot(&backup).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&backup).unwrap(), b"earlier verified backup");
        assert!(
            !partial.exists(),
            "failed publication must clean its partial"
        );
    }

    #[test]
    fn corrupt_tx_index_row_is_an_error_not_a_miss() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        storage.save_tx_index("abc", 7).unwrap();
        assert_eq!(storage.get_tx_block_height("abc").unwrap(), Some(7));
        assert_eq!(storage.get_tx_block_height("missing").unwrap(), None);
        storage.db().insert(b"TX_IDX:bad", b"not-a-number").unwrap();
        let err = storage.get_tx_block_height("bad").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_durable_commit_batch_and_recovery() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();

        // 1. Create a storage instance
        let storage = Storage::new(path).unwrap();

        // 2. Form a block and some accounts
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.hash = block.calculate_hash();

        let addr = Address::from_hex(&"01".repeat(32)).unwrap();
        let account = Account::with_balance(addr, 500);

        let batch = DurableCommitBatch {
            block: block.clone(),
            state_root: "dummy_state_root".to_string(),
            finality_cert: None,
            global_headers: vec![],
            bridge_state: None,
            accounts: vec![(addr, account)],
            removed_accounts: vec![],
        };

        // 3. Commit it!
        storage.commit_durable_batch(&batch).unwrap();

        // 4. Verify successfully written
        let loaded_block = storage.get_block_by_height(1).unwrap().unwrap();
        assert_eq!(loaded_block.hash, block.hash);

        let accounts = storage.load_all_accounts().unwrap();
        assert_eq!(accounts.get(&addr).unwrap().balance, 500);

        // 5a. Durable tip-1 bridge snapshot (as commit_durable_batch would write).
        use crate::cross_domain::{AssetId, BridgeState};
        let mut bridge_h1 = BridgeState::new();
        let asset = AssetId([0x11u8; 32]);
        bridge_h1.register_asset(asset, 1).unwrap();
        let bridge_h1_root = bridge_h1.root();
        let bridge_h1_bytes = encode(&bridge_h1).unwrap();
        storage
            .db
            .insert(b"BRIDGE_STATE", bridge_h1_bytes.as_slice())
            .unwrap();
        storage
            .db
            .insert(b"BRIDGE_STATE_AT:1", bridge_h1_bytes.as_slice())
            .unwrap();

        // 5b. Simulate an interrupted commit at height 2 with a poisoned
        // bridge state, so the rollback has something to undo.
        storage.db.insert(b"IN_PROGRESS_HEIGHT", b"2").unwrap();
        let mut block2 = Block::new(2, block.hash.clone(), vec![]);
        block2.hash = block2.calculate_hash();
        storage
            .db
            .insert(block2.hash.as_bytes(), encode(&block2).unwrap())
            .unwrap();
        storage
            .db
            .insert(b"HEIGHT:2", block2.hash.as_bytes())
            .unwrap();
        storage.db.insert(b"STATE_ROOT:2", b"half_state").unwrap();
        storage.db.insert(b"LAST", block2.hash.as_bytes()).unwrap();
        storage.db.insert(b"CANONICAL_HEIGHT", b"2").unwrap();
        let mut bridge_poison = BridgeState::new();
        let poison_asset = AssetId([0xFFu8; 32]);
        bridge_poison.register_asset(poison_asset, 9).unwrap();
        let poison_root = bridge_poison.root();
        assert_ne!(bridge_h1_root, poison_root);
        let poison_bytes = encode(&bridge_poison).unwrap();
        storage
            .db
            .insert(b"BRIDGE_STATE", poison_bytes.as_slice())
            .unwrap();
        storage
            .db
            .insert(b"BRIDGE_STATE_AT:2", poison_bytes.as_slice())
            .unwrap();
        storage.db.flush().unwrap();

        // Drop the first storage handle to release the file lock
        drop(storage);

        // 6. Instantiate a new storage on the same path, which triggers recovery
        let storage2 = Storage::new(path).unwrap();

        // 7. Verify recovery successfully rolled back height 2 and restored tip to height 1
        assert!(storage2.db.get(b"IN_PROGRESS_HEIGHT").unwrap().is_none());
        assert!(storage2.get_block_by_height(2).unwrap().is_none());
        assert_eq!(storage2.get_canonical_height().unwrap(), 1);
        assert_eq!(storage2.get_last_hash().unwrap().unwrap(), block.hash);
        // Live BRIDGE_STATE must match tip-1 snapshot, not poison.
        let restored = storage2
            .load_bridge_state()
            .unwrap()
            .expect("bridge state restored");
        assert_eq!(
            restored.root(),
            bridge_h1_root,
            "bridge must roll back to tip-1 after interrupted H=2"
        );
        assert!(storage2.db.get(b"BRIDGE_STATE_AT:2").unwrap().is_none());
    }

    /// An account with no authorization program must survive the exact write
    /// and read pair the durable commit uses. `bincode` is not self describing,
    /// so a `skip_serializing_if` on `Account::auth_program_hash` wrote a
    /// shorter row than the decoder expects and every persisted account failed
    /// to load with `unexpected end of file`. Reverting the attribute makes this
    /// test fail at the decode step, not at the assertion.
    #[test]
    fn a_program_free_account_survives_the_durable_encode_decode_pair() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let addr = Address::from_hex(&"02".repeat(32)).unwrap();
        let account = Account::with_balance(addr, 42);

        storage.save_account(&addr, &account).unwrap();
        let loaded = storage.load_all_accounts().unwrap();
        let stored = loaded.get(&addr).expect("account row decodes");
        assert_eq!(stored.balance, 42);
        assert_eq!(stored.nonce, 0);
        assert_eq!(stored.frac_attos, 0);
        assert_eq!(stored.auth_program_hash, None);
    }

    /// The program-authorized shape round trips through the same path, so the
    /// fix is not a "drop the field" answer: both `Some` and `None` decode.
    #[test]
    fn a_program_authorized_account_survives_the_durable_encode_decode_pair() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let addr = Address::from_hex(&"03".repeat(32)).unwrap();
        let program = [0x5Au8; 32];
        let account = Account::with_auth_program(addr, 7, program);

        storage.save_account(&addr, &account).unwrap();
        let loaded = storage.load_all_accounts().unwrap();
        let stored = loaded.get(&addr).expect("account row decodes");
        assert_eq!(stored.balance, 7);
        assert_eq!(stored.auth_program_hash, Some(program));
    }

    /// A commit that carries no bridge state still leaves a snapshot at its
    /// height, so a rollback from the next height restores the live state
    /// instead of deleting it. Measured before the fix: commit H=1 with
    /// bridge state, commit H=2 with `None`, interrupt at H=3, and the
    /// recovery removed `BRIDGE_STATE` outright.
    #[test]
    fn a_commit_without_bridge_state_carries_the_live_snapshot_forward() {
        use crate::cross_domain::{AssetId, BridgeState};
        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let storage = Storage::new(path).unwrap();

        let mut block1 = Block::new(1, "0".repeat(64), vec![]);
        block1.hash = block1.calculate_hash();
        let mut bridge = BridgeState::new();
        bridge.register_asset(AssetId([0x22u8; 32]), 1).unwrap();
        let root = bridge.root();
        storage
            .commit_durable_batch(&DurableCommitBatch {
                block: block1.clone(),
                state_root: "s1".into(),
                finality_cert: None,
                global_headers: vec![],
                bridge_state: Some(bridge),
                accounts: vec![],
                removed_accounts: vec![],
            })
            .unwrap();

        let mut block2 = Block::new(2, block1.hash, vec![]);
        block2.hash = block2.calculate_hash();
        storage
            .commit_durable_batch(&DurableCommitBatch {
                block: block2,
                state_root: "s2".into(),
                finality_cert: None,
                global_headers: vec![],
                bridge_state: None,
                accounts: vec![],
                removed_accounts: vec![],
            })
            .unwrap();
        assert!(
            storage.db.get(b"BRIDGE_STATE_AT:2").unwrap().is_some(),
            "height 2 carries the live snapshot forward"
        );

        // Interrupt at height 3 with nothing else written.
        storage.db.insert(b"IN_PROGRESS_HEIGHT", b"3").unwrap();
        storage.db.flush().unwrap();
        drop(storage);

        let storage2 = Storage::new(path).unwrap();
        let restored = storage2
            .load_bridge_state()
            .unwrap()
            .expect("the bridge state valid at height 2 survives the rollback");
        assert_eq!(restored.root(), root);
        assert_eq!(storage2.get_canonical_height().unwrap(), 2);
    }

    /// Present-but-unreadable height markers are errors, not height 0.
    #[test]
    fn corrupt_height_markers_are_reported_not_read_as_zero() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let storage = Storage::new(path).unwrap();
        storage.db.insert(b"CANONICAL_HEIGHT", b"forty").unwrap();
        assert!(storage.get_canonical_height().is_err());
        storage.db.insert(b"CANONICAL_HEIGHT", b"40").unwrap();
        assert_eq!(storage.get_canonical_height().unwrap(), 40);

        storage.db.insert(b"IN_PROGRESS_HEIGHT", b"x").unwrap();
        storage.db.flush().unwrap();
        drop(storage);
        assert!(
            Storage::new(path).is_err(),
            "a corrupt in-progress marker must stop the open, not roll back genesis"
        );
    }

    #[cfg(all(not(miri), unix))]
    #[test]
    fn restore_snapshot_refuses_a_symlink_target_directory() {
        let root = tempdir().unwrap();
        let source_dir = root.path().join("source-db");
        let source = Storage::new(source_dir.to_str().unwrap()).unwrap();
        let genesis = Block::genesis();
        source.commit_block(&genesis, &genesis.state_root).unwrap();

        let backup = root.path().join("node.backup");
        source.create_snapshot(&backup).unwrap();
        drop(source);

        let actual_target = root.path().join("actual-target");
        std::fs::create_dir(&actual_target).unwrap();
        let symlink_target = root.path().join("restore-target");
        std::os::unix::fs::symlink(&actual_target, &symlink_target).unwrap();

        let error = Storage::restore_snapshot(&backup, &symlink_target).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(std::fs::symlink_metadata(&symlink_target)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_dir(&actual_target).unwrap().count(), 0);

        std::fs::remove_file(&symlink_target).unwrap();
        let dangling_target = root.path().join("dangling-target");
        std::os::unix::fs::symlink(&dangling_target, &symlink_target).unwrap();
        let error = Storage::restore_snapshot(&backup, &symlink_target).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!dangling_target.exists());
    }

    #[test]
    fn backup_restore_roundtrip_is_integrity_checked_and_non_destructive() {
        let source_dir = tempdir().unwrap();
        let backup_dir = tempdir().unwrap();
        let restore_parent = tempdir().unwrap();
        let source = Storage::new(source_dir.path().to_str().unwrap()).unwrap();
        let genesis = Block::genesis();
        source.commit_block(&genesis, &genesis.state_root).unwrap();

        let backup = backup_dir.path().join("node.backup");
        source.create_snapshot(&backup).unwrap();
        assert!(backup.exists());
        assert!(!backup.with_extension("backup.partial").exists());
        drop(source);

        let restored_path = restore_parent.path().join("restored.db");
        std::fs::create_dir(&restored_path).unwrap();
        Storage::restore_snapshot(&backup, &restored_path).unwrap();
        let restored = Storage::new(restored_path.to_str().unwrap()).unwrap();
        assert_eq!(
            restored.get_block_by_height(0).unwrap().unwrap().hash,
            genesis.hash
        );
        assert!(restored.check_integrity().unwrap().is_empty());
        drop(restored);

        let error = Storage::restore_snapshot(&backup, &restored_path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn restore_rejects_duplicate_keys_and_missing_schema() {
        let root = tempdir().unwrap();
        let write_backup = |name: &str, entries: Vec<(Vec<u8>, Vec<u8>)>| {
            let payload = encode(&entries).unwrap();
            let backup = DatabaseBackupV1 {
                format_version: 1,
                entries_hash: crate::core::hash::calculate_hash_bytes(&payload),
                entries,
            };
            let path = root.path().join(name);
            std::fs::write(&path, encode(&backup).unwrap()).unwrap();
            path
        };

        let duplicate = write_backup(
            "duplicate.backup",
            vec![
                (b"SCHEMA_VERSION".to_vec(), b"1".to_vec()),
                (b"SCHEMA_VERSION".to_vec(), b"1".to_vec()),
            ],
        );
        let duplicate_target = root.path().join("duplicate-target");
        let error = Storage::restore_snapshot(&duplicate, &duplicate_target).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("duplicate database keys"));
        assert!(!duplicate_target.exists());

        let missing_schema = write_backup(
            "missing-schema.backup",
            vec![(b"LAST".to_vec(), b"00".to_vec())],
        );
        let missing_schema_target = root.path().join("missing-schema-target");
        let error = Storage::restore_snapshot(&missing_schema, &missing_schema_target).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("no schema version"));
        assert!(!missing_schema_target.exists());
    }

    #[test]
    fn backup_decoder_is_bounded_and_rejects_trailing_bytes() {
        let mut excessive_allocation = 1u32.to_le_bytes().to_vec();
        excessive_allocation.extend_from_slice(&[0; 32]);
        excessive_allocation.extend_from_slice(&u64::MAX.to_le_bytes());
        let error = decode_database_backup(&excessive_allocation)
            .err()
            .expect("an input-sized limit must reject the declared vector length");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        let msg = error.to_string();
        assert!(
            msg.contains("size limit")
                || msg.contains("unexpected end of file")
                || msg.contains("payload-derived budget"),
            "{error}"
        );

        let root = tempdir().unwrap();
        let entries = vec![(b"SCHEMA_VERSION".to_vec(), b"1".to_vec())];
        let payload = encode(&entries).unwrap();
        let backup = DatabaseBackupV1 {
            format_version: 1,
            entries_hash: crate::core::hash::calculate_hash_bytes(&payload),
            entries,
        };
        let mut bytes = encode(&backup).unwrap();
        bytes.extend_from_slice(b"unauthenticated suffix");
        let path = root.path().join("trailing.backup");
        std::fs::write(&path, bytes).unwrap();
        let error = Storage::verify_snapshot(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn load_mempool_txs_drops_corrupt_entries_without_aborting_startup() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        storage
            .db
            .insert(b"MEMPOOL:corrupt", b"not-a-transaction")
            .unwrap();
        storage.db.flush().unwrap();

        let restored = storage.load_mempool_txs().unwrap();
        assert!(restored.is_empty());
        assert!(storage.db.get(b"MEMPOOL:corrupt").unwrap().is_none());
    }

    /// One bad SEEN record failed the whole load, so the node ran
    /// with no checkpoints and no double-sign memory.
    #[test]
    fn load_all_seen_blocks_skips_corrupt_records() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let producer = Address::from([7u8; 32]);
        let mut header = crate::core::block::BlockHeader::from_block(&Block::genesis());
        header.index = 5;
        header.producer = Some(producer);
        storage.save_seen_block(&header, b"sig").unwrap();
        let bad_value_key = format!("SEEN:{producer}:6");
        storage
            .db
            .insert(bad_value_key.as_bytes(), b"not-a-header")
            .unwrap();
        storage.db.insert(b"SEEN:not-hex:7", b"junk").unwrap();
        let bad_height_key = format!("SEEN:{producer}:abc");
        storage
            .db
            .insert(bad_height_key.as_bytes(), b"junk")
            .unwrap();

        let seen = storage.load_all_seen_blocks().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen.contains_key(&(producer, 5)));
        assert!(storage.db.get(bad_value_key.as_bytes()).unwrap().is_none());
        assert!(storage.db.get(b"SEEN:not-hex:7").unwrap().is_none());
    }

    #[test]
    fn sled_open_with_retry_waits_for_lock_release() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("contended.db");
        let holder = sled::open(&path).unwrap();
        // Release the lock shortly after the first open attempt fails; the
        // Retry loop must observe the release and succeed instead of giving up
        // After a single attempt (the old restore path failed this race).
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            drop(holder);
        });
        let db = super::sled_open_with_retry(&path).unwrap();
        releaser.join().unwrap();
        drop(db);
    }

    #[test]
    fn sled_open_with_retry_reports_persistent_contention() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("held.db");
        let _holder = sled::open(&path).unwrap();
        // With the lock held for the whole call, the helper must exhaust its
        // Retries and surface sled's lock error rather than panicking or
        // Blocking forever.
        let err = super::sled_open_with_retry(&path).unwrap_err();
        assert!(err.to_string().contains("could not acquire lock"));
    }

    fn commit_chain(storage: &Storage, len: u64) -> Vec<Block> {
        let mut blocks: Vec<Block> = Vec::new();
        for i in 0..len {
            let prev = blocks
                .last()
                .map_or_else(|| "0".repeat(64), |b| b.hash.clone());
            let mut b = Block::new(i, prev, vec![]);
            b.hash = b.calculate_hash();
            storage.commit_block(&b, "root").unwrap();
            blocks.push(b);
        }
        blocks
    }

    #[test]
    fn repair_index_fails_on_gap() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blocks = commit_chain(&storage, 3);
        storage.db.remove(blocks[1].hash.as_bytes()).unwrap();

        let err = storage.repair_index().unwrap_err();
        assert!(
            err.contains(&blocks[1].hash),
            "error names the missing hash"
        );
    }

    #[test]
    fn repair_index_ok_on_intact_chain() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blocks = commit_chain(&storage, 3);
        storage.db.remove(b"HEIGHT:1").unwrap();

        storage.repair_index().unwrap();
        let b1 = storage.get_block_by_height(1).unwrap().unwrap();
        assert_eq!(b1.hash, blocks[1].hash);
    }

    /// Chain of `len` blocks where block 1 carries one transaction.
    fn commit_chain_with_tx(storage: &Storage, len: u64) -> (Vec<Block>, String) {
        let from = Address::from_hex(&"01".repeat(32)).unwrap();
        let to = Address::from_hex(&"02".repeat(32)).unwrap();
        let tx = crate::core::transaction::Transaction::new(from, to, 5, vec![]);
        let tx_hash = tx.hash.clone();
        let mut blocks: Vec<Block> = Vec::new();
        for i in 0..len {
            let prev = blocks
                .last()
                .map_or_else(|| "0".repeat(64), |b| b.hash.clone());
            let txs = if i == 1 { vec![tx.clone()] } else { vec![] };
            let mut b = Block::new(i, prev, txs);
            b.hash = b.calculate_hash();
            storage.commit_block(&b, "root").unwrap();
            blocks.push(b);
        }
        (blocks, tx_hash)
    }

    /// A commit over a height that already holds a block writes no
    /// recovery marker, so recovery can never delete the committed block.
    #[test]
    fn a_recommit_of_a_committed_height_needs_no_progress_marker() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        assert!(storage.needs_progress_marker(1).unwrap());

        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.hash = block.calculate_hash();
        let batch = DurableCommitBatch {
            block,
            state_root: "root".to_string(),
            finality_cert: None,
            global_headers: vec![],
            bridge_state: None,
            accounts: vec![],
            removed_accounts: vec![],
        };
        storage.commit_durable_batch(&batch).unwrap();
        assert!(!storage.needs_progress_marker(1).unwrap());

        storage.commit_durable_batch(&batch).unwrap();
        assert!(storage.db.get(b"IN_PROGRESS_HEIGHT").unwrap().is_none());
        assert_eq!(storage.get_canonical_height().unwrap(), 1);
        assert!(storage.get_block_by_height(1).unwrap().is_some());
    }

    /// A `previous_hash` cycle ends the walk with an error instead of
    /// looping on the boot path.
    #[test]
    fn a_previous_hash_cycle_is_an_error_not_a_loop() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let looped = "ab".repeat(32);
        let mut block = Block::new(1, looped.clone(), vec![]);
        block.hash = looped;
        storage.commit_block(&block, "root").unwrap();

        assert!(storage.load_chain().is_err());
        assert!(storage.repair_index().is_err());
    }

    /// A record stored under a key other than its own hash is refused.
    #[test]
    fn a_record_under_the_wrong_hash_is_refused() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blocks = commit_chain(&storage, 2);
        let wrong = "cd".repeat(32);
        storage
            .db
            .insert(wrong.as_bytes(), encode(&blocks[1]).unwrap())
            .unwrap();
        storage.db.insert(b"LAST", wrong.as_bytes()).unwrap();

        assert!(storage.load_chain().is_err());
    }

    /// A pruned store loads as one linked chain from genesis, and gives up
    /// exactly the rows that described the bodies.
    #[test]
    fn a_body_prune_keeps_every_header_and_the_chain_loads() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let (blocks, tx_hash) = commit_chain_with_tx(&storage, 5);
        assert_eq!(storage.bodies_pruned_through().unwrap(), 0);

        assert_eq!(storage.prune_block_bodies(3).unwrap(), 3);
        assert_eq!(storage.bodies_pruned_through().unwrap(), 3);
        assert_eq!(storage.get_tx_block_height(&tx_hash).unwrap(), None);

        let loaded = storage.load_chain().unwrap();
        assert_eq!(loaded.len(), blocks.len());
        for (held, original) in loaded.iter().zip(&blocks) {
            assert_eq!(held.hash, original.hash);
            assert_eq!(held.calculate_hash(), original.hash);
            assert_eq!(held.tx_root, original.tx_root);
            if held.index > 3 {
                assert_eq!(held, original, "a kept block is untouched");
            } else {
                assert!(held.transactions.is_empty());
            }
        }
        let carrier = loaded.iter().find(|b| b.index == 1).unwrap();
        assert!(carrier.body_is_pruned());
        for height in 0..5 {
            assert!(storage.get_state_root(height).unwrap().is_some());
        }
        assert_eq!(storage.check_integrity().unwrap(), Vec::<String>::new());
        storage.repair_index().unwrap();
        assert_eq!(storage.bodies_pruned_through().unwrap(), 3);
    }

    /// A second prune goes on where the first stopped, and a bound at or below
    /// the reached height changes nothing.
    #[test]
    fn a_body_prune_continues_and_never_goes_back() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let _ = commit_chain_with_tx(&storage, 6);
        assert_eq!(storage.prune_block_bodies(2).unwrap(), 2);
        assert_eq!(storage.prune_block_bodies(2).unwrap(), 0);
        assert_eq!(storage.prune_block_bodies(1).unwrap(), 0);
        assert_eq!(storage.prune_block_bodies(4).unwrap(), 2);
        assert_eq!(storage.bodies_pruned_through().unwrap(), 4);
    }

    /// A height with no block is damage. Skipping it would record bodies as
    /// pruned that were never there.
    #[test]
    fn a_body_prune_stops_at_a_missing_block() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let _ = commit_chain_with_tx(&storage, 4);
        assert!(storage.prune_block_bodies(9).is_err());
        assert_eq!(storage.bodies_pruned_through().unwrap(), 0);
        assert!(!storage
            .get_block_by_height(1)
            .unwrap()
            .unwrap()
            .body_is_pruned());
    }

    /// An unreadable watermark is not "nothing was pruned": a start that
    /// believed that would replay headers as if they were empty blocks.
    #[test]
    fn an_unreadable_prune_height_is_reported() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        storage
            .db
            .insert(BODIES_PRUNED_THROUGH, &b"twelve"[..])
            .unwrap();
        assert!(storage.bodies_pruned_through().is_err());
        assert!(storage.prune_block_bodies(1).is_err());
    }

    /// `delete_block` left the `TX_IDX` row pointing at a deleted block.
    #[test]
    fn delete_block_removes_its_tx_index_rows() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let (_blocks, tx_hash) = commit_chain_with_tx(&storage, 3);
        assert_eq!(storage.get_tx_block_height(&tx_hash).unwrap(), Some(1));

        storage.delete_block(1).unwrap();
        assert_eq!(storage.get_tx_block_height(&tx_hash).unwrap(), None);
    }

    /// A reorg that replaces or drops checkpoint global headers must remove the
    /// superseded rows from disk. Leaving them behind made the next restart read
    /// a non-contiguous prefix and skip every header past the fork point.
    #[test]
    fn prune_global_headers_from_removes_orphaned_rows_and_keeps_a_contiguous_prefix() {
        use crate::consensus::global_block::GlobalBlockHeader;

        let header = |height: u64, prev: [u8; 32], salt: u8| GlobalBlockHeader {
            version: 1,
            global_height: height,
            previous_global_hash: prev,
            chain_id: 45261,
            timestamp_ms: 1_000 + u128::from(height),
            domain_registry_root: [salt; 32],
            domain_commitment_root: [salt; 32],
            message_root: [salt; 32],
            bridge_state_root: [salt; 32],
            replay_nonce_root: [salt; 32],
            proposer: None,
            settlement_finality_root: [salt; 32],
            bud_root: [0u8; 32],
            module_tree_root: [0u8; 32],
            ldf_root: [0u8; 32],
            prev_ldf_root: [0u8; 32],
            final_height: 0,
            finality_policy_id: crate::consensus::global_block::FINALITY_POLICY_ID,
            lane_set_roots: crate::consensus::global_block::LaneSetRoots::default(),
            deep_lock_digest: [0u8; 32],
            echo_root: [0u8; 32],
            sidecar_hash: [0u8; 32],
            ai_root: None,
            identity_root: None,
            checkpoint_height: height,
            external_intake_root: None,
            app_binding_root: None,
            delegation_root: None,
            object_layer_root: None,
            proof_root: None,
            proven_height: 0,
            ulp_domains_root: None,
            finality_certificate_root: None,
        };

        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let zero = header(0, [0u8; 32], 1);
        let one = header(1, zero.calculate_hash_bytes(), 2);
        let two = header(2, one.calculate_hash_bytes(), 3);
        for h in [&zero, &one, &two] {
            storage.save_global_header(h).unwrap();
        }
        assert_eq!(storage.load_global_headers().unwrap().len(), 3);

        storage.prune_global_headers_from(1).unwrap();
        let kept = storage.load_global_headers().unwrap();
        assert_eq!(kept.len(), 1, "only the pre-fork header survives");
        assert_eq!(kept[0].global_height, 0);
        assert_eq!(
            storage.get_global_header(1).unwrap(),
            None,
            "the orphaned row is really gone, not just filtered on read"
        );
    }

    /// A tip whose record is gone is damage. Read as an empty chain it made
    /// the node start over from a new genesis on top of the stored blocks.
    #[test]
    fn load_chain_refuses_a_tip_without_a_record() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        assert!(storage.load_chain().unwrap().is_empty(), "a new store");
        let blocks = commit_chain(&storage, 3);
        storage.db.remove(blocks[2].hash.as_bytes()).unwrap();

        let error = storage.load_chain().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains(&blocks[2].hash), "{error}");
        assert!(!storage.check_integrity().unwrap().is_empty());
    }

    /// A store that recorded blocks and names no tip is not a new store.
    #[test]
    fn load_chain_refuses_a_store_that_names_no_tip() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        commit_chain(&storage, 3);
        storage.db.remove(b"LAST").unwrap();
        assert!(storage.load_chain().is_err());
    }

    /// The batch a commit of `block` on an unchanged state writes.
    fn plain_batch(block: &Block, bridge: &BridgeState) -> DurableCommitBatch {
        DurableCommitBatch {
            block: block.clone(),
            state_root: "root".to_string(),
            finality_cert: None,
            global_headers: vec![],
            bridge_state: Some(bridge.clone()),
            accounts: vec![],
            removed_accounts: vec![],
        }
    }

    /// A child of `parent` told apart from its siblings by `nonce`.
    fn child_of(parent: &Block, nonce: u64, txs: Vec<Transaction>) -> Block {
        let mut block = Block::new(parent.index + 1, parent.hash.clone(), txs);
        block.nonce = nonce;
        block.hash = block.calculate_hash();
        block
    }

    /// One write takes the orphaned blocks out with every row they own and
    /// puts the new ones in, down to the transaction index and the accounts.
    #[test]
    fn commit_reorg_replaces_the_suffix_and_every_row_it_owns() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let storage = Storage::new(path).unwrap();
        let bridge = BridgeState::new();
        let from = Address::from([1u8; 32]);
        let to = Address::from([2u8; 32]);
        let gone = Transaction::new(from, to, 5, vec![]);
        let moved = Transaction::new(from, to, 6, vec![]);

        let genesis = Block::genesis();
        let shared = child_of(&genesis, 0, vec![]);
        let old_a = child_of(&shared, 1, vec![gone.clone(), moved.clone()]);
        let old_b = child_of(&old_a, 1, vec![]);
        let old_c = child_of(&old_b, 1, vec![]);
        for block in [&genesis, &shared, &old_a, &old_b, &old_c] {
            storage
                .commit_durable_batch(&plain_batch(block, &bridge))
                .unwrap();
        }
        let left = Account::with_balance(from, 9);
        storage.save_account(&from, &left).unwrap();

        // The new fork is one block shorter and carries `moved` one higher.
        let new_a = child_of(&shared, 2, vec![]);
        let new_b = child_of(&new_a, 2, vec![moved.clone()]);
        let mut tip = plain_batch(&new_b, &bridge);
        tip.accounts = vec![(to, Account::with_balance(to, 4))];
        tip.removed_accounts = vec![from];
        storage
            .commit_reorg(
                &[old_a.clone(), old_b.clone(), old_c.clone()],
                std::slice::from_ref(&new_a),
                &tip,
            )
            .unwrap();
        drop(storage);

        let storage = Storage::new(path).unwrap();
        assert_eq!(storage.lost_blocks(), 0, "a shorter fork is no loss");
        let hashes: Vec<String> = storage
            .load_chain()
            .unwrap()
            .into_iter()
            .map(|block| block.hash)
            .collect();
        assert_eq!(
            hashes,
            [&genesis, &shared, &new_a, &new_b].map(|block| block.hash.clone())
        );
        assert!(storage.check_integrity().unwrap().is_empty());
        assert_eq!(storage.get_canonical_height().unwrap(), 3);
        for block in [&old_a, &old_b, &old_c] {
            assert!(storage.get_block(&block.hash).unwrap().is_none());
        }
        for row in ["HEIGHT:4", "STATE_ROOT:4", "BRIDGE_STATE_AT:4"] {
            assert!(storage.db.get(row).unwrap().is_none(), "{row} stayed");
        }
        assert_eq!(storage.get_tx_block_height(&gone.hash).unwrap(), None);
        assert_eq!(storage.get_tx_block_height(&moved.hash).unwrap(), Some(3));
        let rows = storage.load_all_accounts().unwrap();
        assert_eq!(rows.keys().collect::<Vec<_>>(), vec![&to]);
        assert!(storage.db.get(b"BRIDGE_STATE_AT:3").unwrap().is_some());
    }

    /// The files of a stopped store.
    fn files_of(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut folders = vec![dir.to_path_buf()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    let name = path.strip_prefix(dir).unwrap().to_path_buf();
                    files.insert(name, std::fs::read(&path).unwrap());
                }
            }
        }
        files
    }

    /// Every row of a store.
    fn rows_of(storage: &Storage) -> BTreeMap<Vec<u8>, Vec<u8>> {
        storage
            .db
            .iter()
            .map(|row| row.map(|(key, value)| (key.to_vec(), value.to_vec())))
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// Do `write` on a store and stop the machine at every point of it: the
    /// log is written front to back, so the disk holds the new bytes up to a
    /// cut and the old ones behind it. Returns how many cuts came back as the
    /// store before the write and how many as the one after it. No cut comes
    /// back as anything else, and none that lies further back loses the write
    /// again.
    fn stop_at_every_point(dir: &Path, write: impl FnOnce(&Storage)) -> (usize, usize) {
        let open = |dir: &Path| Storage::new(dir.to_str().unwrap()).unwrap();
        let old_rows = rows_of(&open(dir));
        let old = files_of(dir);
        {
            let storage = open(dir);
            write(&storage);
        }
        let new = files_of(dir);
        let new_rows = rows_of(&open(dir));
        assert_ne!(old_rows, new_rows);

        let log = Path::new("db");
        let (before, after) = (&old[log], &new[log]);
        let was = |at: usize| before.get(at).copied().unwrap_or(0);
        let changed: Vec<usize> = (0..after.len())
            .filter(|at| after[*at] != was(*at))
            .collect();
        // Every edge of a changed run, and points spread over the inside.
        let step = (changed.len() / 40).max(1);
        let cuts: BTreeSet<usize> = changed
            .iter()
            .enumerate()
            .filter(|(nth, at)| nth % step == 0 || *nth == 0 || changed[nth - 1] + 1 != **at)
            .map(|(_, at)| *at)
            .chain([after.len()])
            .collect();
        let (mut kept_old, mut kept_new) = (0, 0);
        for cut in cuts {
            let torn = tempdir().unwrap();
            for (name, bytes) in &old {
                let path = torn.path().join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, bytes).unwrap();
            }
            let image: Vec<u8> = (0..after.len())
                .map(|at| if at < cut { after[at] } else { was(at) })
                .collect();
            std::fs::write(torn.path().join(log), image).unwrap();
            let storage = open(torn.path());
            let rows = rows_of(&storage);
            if rows == new_rows {
                kept_new += 1;
            } else {
                assert!(rows == old_rows, "half a write came back at byte {cut}");
                assert_eq!(kept_new, 0, "the write was lost again at byte {cut}");
                kept_old += 1;
            }
            assert!(storage.check_integrity().unwrap().is_empty(), "byte {cut}");
            assert_eq!(storage.lost_blocks(), 0, "byte {cut}: a stop is no loss");
        }
        (kept_old, kept_new)
    }

    /// A node that stops at any point of a write starts with all of it or none
    /// of it: the commit of a block, and the replacement of a fork.
    #[test]
    fn a_stop_at_any_point_of_a_write_leaves_all_of_it_or_none() {
        let dir = tempdir().unwrap();
        let bridge = BridgeState::new();
        let [from, to] = [1u8, 2].map(|byte| Address::from([byte; 32]));
        let genesis = Block::genesis();
        let mut blocks = vec![genesis];
        for height in 1..=4u64 {
            let txs = (0..3)
                .map(|n| Transaction::new(from, to, height * 10 + n, vec![7; 200]))
                .collect();
            let parent = blocks.last().unwrap();
            blocks.push(child_of(parent, 1, txs));
        }
        let with_accounts = |block: &Block| {
            let mut batch = plain_batch(block, &bridge);
            batch.accounts = [from, to]
                .map(|who| (who, Account::with_balance(who, block.index + 1)))
                .to_vec();
            batch
        };
        {
            let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
            for block in &blocks[..3] {
                storage.commit_durable_batch(&with_accounts(block)).unwrap();
            }
        }
        for block in &blocks[3..] {
            let (old, new) = stop_at_every_point(dir.path(), |storage| {
                storage.commit_durable_batch(&with_accounts(block)).unwrap();
            });
            assert!(old > 10 && new > 0, "{old} before, {new} after");
        }

        let fork = child_of(&blocks[2], 2, vec![Transaction::new(from, to, 99, vec![])]);
        let tip = child_of(&fork, 2, vec![]);
        let mut batch = plain_batch(&tip, &bridge);
        batch.removed_accounts = vec![from];
        let (old, new) = stop_at_every_point(dir.path(), |storage| {
            storage
                .commit_reorg(&blocks[3..], std::slice::from_ref(&fork), &batch)
                .unwrap();
        });
        assert!(old > 10 && new > 0, "{old} before, {new} after");
    }

    /// The check above sees a write that is not one write.
    #[test]
    #[should_panic(expected = "half a write came back")]
    fn two_writes_are_told_from_one() {
        let dir = tempdir().unwrap();
        stop_at_every_point(dir.path(), |storage| {
            for row in [b"ONE", b"TWO"] {
                storage.db.insert(row, vec![7u8; 64]).unwrap();
                storage.db.flush().unwrap();
            }
        });
    }

    /// A bit that rots on the disk never changes a block. The store refuses to
    /// open, the chain refuses to load, or it loads as far as it is whole, and
    /// then the store tells how many blocks are gone.
    #[test]
    fn a_rotten_bit_never_loads_as_another_chain() {
        let dir = tempdir().unwrap();
        let bridge = BridgeState::new();
        let mut hashes = Vec::new();
        {
            let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
            let mut block = Block::genesis();
            for nonce in 0..6 {
                storage
                    .commit_durable_batch(&plain_batch(&block, &bridge))
                    .unwrap();
                hashes.push(block.hash.clone());
                block = child_of(&block, nonce, vec![]);
            }
        }
        let files = files_of(dir.path());
        let used = files[Path::new("db")]
            .iter()
            .rposition(|byte| *byte != 0)
            .unwrap();
        let (mut refused, mut shorter, mut whole) = (0, 0, 0);
        for at in (0..160).map(|nth| Some(used * nth / 160)).chain([None]) {
            let rotten = tempdir().unwrap();
            for (name, bytes) in &files {
                let mut bytes = bytes.clone();
                if let Some(at) = at.filter(|_| name == Path::new("db")) {
                    bytes[at] ^= 0x10;
                }
                std::fs::write(rotten.path().join(name), bytes).unwrap();
            }
            // sled answers some damage with a panic, which ends the node.
            let loaded = std::panic::catch_unwind(|| {
                let storage = Storage::new(rotten.path().to_str().unwrap())?;
                Ok::<_, std::io::Error>((storage.load_chain()?, storage.lost_blocks()))
            });
            match loaded {
                Ok(Ok((chain, lost))) => {
                    let found: Vec<&String> = chain.iter().map(|block| &block.hash).collect();
                    assert!(
                        found.len() <= hashes.len()
                            && found.iter().zip(&hashes).all(|(a, b)| *a == b),
                        "byte {at:?} loads another chain"
                    );
                    assert_eq!(
                        lost,
                        (hashes.len() - found.len()) as u64,
                        "byte {at:?}: the loss is not told"
                    );
                    if found.len() == hashes.len() {
                        whole += 1;
                    } else {
                        shorter += 1;
                    }
                }
                Ok(Err(_)) | Err(_) => refused += 1,
            }
        }
        assert!(
            shorter > 100 && whole > 0,
            "{refused} refused, {shorter} shorter, {whole} whole"
        );
    }

    /// Heights that still have a bridge checkpoint, in order.
    fn bridge_checkpoints(storage: &Storage) -> Vec<u64> {
        let mut heights: Vec<u64> = storage
            .db
            .scan_prefix(super::BRIDGE_CHECKPOINT_PREFIX)
            .keys()
            .map(|key| {
                let key = key.unwrap();
                let digits = key.strip_prefix(super::BRIDGE_CHECKPOINT_PREFIX).unwrap();
                from_utf8(digits).unwrap().parse().unwrap()
            })
            .collect();
        heights.sort_unstable();
        heights
    }

    /// The store keeps the two bridge checkpoints a rollback can ask for. It
    /// used to keep a full copy of the bridge state for every block.
    #[test]
    fn bridge_checkpoints_do_not_grow_with_the_chain() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let storage = Storage::new(path).unwrap();
        let bridge = BridgeState::new();
        let mut parent = Block::genesis();
        for _ in 0..12 {
            storage
                .commit_durable_batch(&plain_batch(&parent, &bridge))
                .unwrap();
            assert!(bridge_checkpoints(&storage).len() <= 2);
            parent = child_of(&parent, 0, vec![]);
        }
        assert_eq!(bridge_checkpoints(&storage), vec![10, 11]);

        // A store written by an older build is cleaned when it is opened, and
        // a checkpoint of a fork above the tip goes too.
        for height in [3u64, 7, 40] {
            let row = format!("BRIDGE_STATE_AT:{height}");
            storage.db.insert(row.as_bytes(), b"old").unwrap();
        }
        storage.db.flush().unwrap();
        drop(storage);
        let storage = Storage::new(path).unwrap();
        assert_eq!(bridge_checkpoints(&storage), vec![10, 11]);

        // The one that is left is the one a rollback restores.
        storage.db.insert(b"IN_PROGRESS_HEIGHT", b"12").unwrap();
        storage.db.flush().unwrap();
        drop(storage);
        let storage = Storage::new(path).unwrap();
        let restored = storage.load_bridge_state().unwrap().expect("kept");
        assert_eq!(restored.root(), bridge.root());
    }

    /// The audit after a repair reads the whole chain again. The repair left
    /// the canonical height at 0 and the audit then passed on one block.
    #[test]
    fn a_repair_leaves_the_canonical_height_at_the_tip() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blocks = commit_chain(&storage, 6);
        storage.db.remove(b"HEIGHT:3").unwrap();
        // Rows of a fork this store left.
        for row in ["HEIGHT:6", "HEIGHT:7", "STATE_ROOT:7"] {
            storage.db.insert(row, b"stale").unwrap();
        }

        storage.repair_index().unwrap();
        assert_eq!(storage.get_canonical_height().unwrap(), 5);
        assert_eq!(
            storage.get_block_by_height(3).unwrap().unwrap().hash,
            blocks[3].hash
        );
        for row in ["HEIGHT:6", "HEIGHT:7", "STATE_ROOT:7"] {
            assert!(storage.db.get(row).unwrap().is_none(), "{row} stayed");
        }
        assert!(storage.check_integrity().unwrap().is_empty());
    }

    /// A repair that meets a gap changes nothing.
    #[test]
    fn a_repair_that_fails_changes_no_row() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blocks = commit_chain(&storage, 5);
        storage.db.remove(b"HEIGHT:3").unwrap();
        storage.db.remove(blocks[1].hash.as_bytes()).unwrap();
        let before: Vec<_> = storage.db.iter().map(Result::unwrap).collect();

        assert!(storage.repair_index().is_err());
        let after: Vec<_> = storage.db.iter().map(Result::unwrap).collect();
        assert_eq!(before, after);
    }

    /// Damage above the canonical height is reported. Finality used to write
    /// its own height there, so the blocks above it were never read.
    #[test]
    fn check_integrity_reads_up_to_the_tip() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blocks = commit_chain(&storage, 6);
        storage.db.insert(b"CANONICAL_HEIGHT", b"2").unwrap();
        assert!(storage.check_integrity().unwrap().is_empty());

        storage.db.remove(blocks[4].hash.as_bytes()).unwrap();
        assert!(!storage.check_integrity().unwrap().is_empty());
    }

    /// A pruned prefix is not reported as damage by the audit.
    #[test]
    fn check_integrity_accepts_a_pruned_prefix_but_not_a_gap() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        commit_chain(&storage, 5);
        storage.delete_block(0).unwrap();
        storage.delete_block(1).unwrap();
        assert!(storage.check_integrity().unwrap().is_empty());

        storage.delete_block(3).unwrap();
        assert!(!storage.check_integrity().unwrap().is_empty());
    }

    /// A dangling height index is an error, not a short chain.
    #[test]
    fn load_chain_reports_a_missing_indexed_parent() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blocks = commit_chain(&storage, 4);
        storage.delete_block(0).unwrap();
        assert_eq!(storage.load_chain().unwrap().len(), 3);

        storage.db.remove(blocks[1].hash.as_bytes()).unwrap();
        assert!(storage.load_chain().is_err());
    }

    #[test]
    fn pruning_witnesses_keeps_the_block_hash_and_happens_once() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blocks = commit_chain(&storage, 3);
        assert!(!storage.is_witness_pruned(1).unwrap());
        assert!(storage.prune_block_witnesses(1).unwrap());
        assert!(storage.is_witness_pruned(1).unwrap());
        assert!(!storage.prune_block_witnesses(1).unwrap());
        let kept = storage.get_block_by_height(1).unwrap().expect("body kept");
        assert_eq!(kept.hash, blocks[1].hash);
        assert!(kept.transactions.iter().all(|tx| tx.signature.is_none()));
        storage.delete_block(1).unwrap();
        assert!(!storage.is_witness_pruned(1).unwrap());
    }
}

#[cfg(test)]
mod storage_decode_locks {
    /// The decoder must accept exactly one wire format.
    ///
    /// `decode` used to try bincode and then fall back to
    /// `serde_json::from_slice`, while `encode` only ever writes bincode. That
    /// gave one stored type two accepted parsers on a path with a single
    /// producer: the fallback could only succeed on bytes this node did not
    /// write.
    #[test]
    fn json_is_no_longer_accepted_where_only_bincode_is_written() {
        #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
        struct Stored {
            a: u64,
            b: String,
        }

        let value = Stored {
            a: 7,
            b: "seven".to_string(),
        };

        // What `encode` writes still round-trips.
        let bin = super::encode(&value).expect("bincode encode");
        let back: Stored = super::decode(&bin).expect("bincode decode");
        assert_eq!(back, value);

        // JSON for the same type must now be rejected rather than silently
        // decoded into a second representation of the same record.
        let json = serde_json::to_vec(&value).expect("json encode");
        assert!(
            super::decode::<Stored>(&json).is_err(),
            "JSON must not decode on a path where only bincode is written"
        );
    }

    /// What removing the fallback does and does not buy.
    ///
    /// It removes a *second* parser from a single-producer path. It does not
    /// make bincode strict: bincode 1.x reads a `u64` as eight raw bytes and
    /// does not require the input to be fully consumed by default, so
    /// arbitrary bytes can still decode into a structurally valid value.
    /// Measured on this very input:
    ///
    ///     decode::<Stored>(b"{\"a\":\"not-a-number\"}")
    ///       -> Ok(Stored { a: 8029392818728411771 })
    ///
    /// So integrity on this path rests on the checksum in
    /// `decode_database_backup` and on the database file itself, not on the
    /// decoder rejecting nonsense. Pinned here so nobody reads the fallback
    /// removal as "corrupt input is now caught".
    #[test]
    fn removing_the_fallback_does_not_make_bincode_strict() {
        #[derive(serde::Serialize, serde::Deserialize, Debug)]
        struct Stored {
            a: u64,
        }
        // Eight or more bytes decode into *some* u64 regardless of meaning.
        let loose = super::decode::<Stored>(b"{\"a\":\"not-a-number\"}");
        assert!(
            loose.is_ok(),
            "bincode is not strict here; if this starts failing the decoder \
             changed and the comment above needs revisiting"
        );
        // Too short to hold a u64 - this genuinely fails.
        assert!(super::decode::<Stored>(b"\xff\xff\xff").is_err());
    }

    /// A database written by a newer schema is refused, not opened.
    #[test]
    fn a_newer_schema_version_refuses_to_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_str().expect("utf-8 path");
        let storage = super::Storage::new(path).expect("storage opens");
        storage
            .db
            .insert(b"SCHEMA_VERSION", b"2".to_vec())
            .expect("write newer version");
        storage.db.flush().expect("flush");
        drop(storage);

        let err = super::Storage::new(path).expect_err("a newer schema must not open");
        assert!(err.to_string().contains("newer than this binary"), "{err}");
    }

    /// A present-but-unreadable schema version must not read as zero.
    ///
    /// `unwrap_or(0)` turned a corrupted byte into "fresh database", which is
    /// the one value that makes `apply_migrations` re-run every migration
    /// against populated data.
    #[test]
    fn a_corrupt_schema_version_refuses_to_boot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage =
            super::Storage::new(dir.path().to_str().expect("utf-8 path")).expect("storage opens");

        // `Storage::new` runs migrations, so an opened database already
        // carries the current version. What matters is that it reads back as
        // a number rather than being invented.
        let opened = storage.schema_version().expect("opened version reads");

        // Same-module test: reach the sled handle directly to plant the
        // corruption a failing disk would produce.
        storage
            .db
            .insert(b"SCHEMA_VERSION", b"not-a-number".to_vec())
            .expect("write corrupt version");
        let err = storage
            .schema_version()
            .expect_err("a corrupt schema version must be an error, not 0");
        let msg = err.to_string();
        assert!(msg.contains("SCHEMA_VERSION"), "msg: {msg}");
        assert!(msg.contains("Refusing to boot"), "msg: {msg}");

        // And a readable version is still just read, not defaulted.
        assert!(opened >= 1, "an opened database reports its real version");
    }

    #[test]
    fn bud_verified_symbols_persist_across_reopen_and_delete_by_object() {
        use crate::bud::custody::symbol_leaf;
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::prepare_public_upload;
        use crate::bud::symbol_protocol::{build_symbol_range_response, SymbolRangeRequest};

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_str().expect("utf-8 path");
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let up_a = prepare_public_upload(
            b"persisted bud payload a",
            &profile,
            &BudLimits::default(),
            4,
        )
        .unwrap();
        let up_b = prepare_public_upload(
            b"persisted bud payload b",
            &profile,
            &BudLimits::default(),
            4,
        )
        .unwrap();
        let leaves_a: Vec<(u32, [u8; 32])> = up_a.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let leaves_b: Vec<(u32, [u8; 32])> = up_b.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let obj_a = up_a.record.commitment;
        let obj_b = up_b.record.commitment;
        let holder = [0x44u8; 32];
        let items_a = build_symbol_range_response(
            &SymbolRangeRequest {
                object: obj_a,
                segment: 0,
                first_esi: 0,
                count: 4,
            },
            &leaves_a,
            &up_a.segments[0],
        )
        .unwrap()
        .items;
        let items_b = build_symbol_range_response(
            &SymbolRangeRequest {
                object: obj_b,
                segment: 0,
                first_esi: 0,
                count: 4,
            },
            &leaves_b,
            &up_b.segments[0],
        )
        .unwrap()
        .items;

        let storage = super::Storage::new(path).expect("storage opens");
        storage
            .put_bud_verified_symbols(&holder, &obj_a, 0, &items_a)
            .unwrap();
        storage
            .put_bud_verified_symbols(&holder, &obj_b, 0, &items_b)
            .unwrap();
        drop(storage);

        let reopened = super::Storage::new(path).expect("storage reopens");
        let got_a = reopened
            .get_bud_verified_symbols(&holder, &obj_a, 0, 1, 2)
            .unwrap();
        assert_eq!(got_a.len(), 2);
        assert_eq!(got_a[0].symbol.esi, 1);
        assert_eq!(got_a[1].symbol.esi, 2);
        assert_eq!(reopened.delete_bud_object_symbols(&obj_a).unwrap(), 4);
        assert!(reopened
            .get_bud_verified_symbols(&holder, &obj_a, 0, 0, 4)
            .unwrap()
            .is_empty());
        assert_eq!(
            reopened
                .get_bud_verified_symbols(&holder, &obj_b, 0, 0, 4)
                .unwrap()
                .len(),
            4
        );
        held_symbols_are_read_from_an_index_that_carries_no_symbol_bytes(
            reopened, path, &holder, &obj_a, &obj_b,
        );
    }

    /// The custody duty reads which symbols a node keeps from the held-symbol
    /// index, never from the symbol rows: a holder of a large object used to
    /// re-read its whole share from disk on every slot. The index rows carry
    /// no bytes, leave with their object, and a database written before the
    /// index existed rebuilds it on open.
    fn held_symbols_are_read_from_an_index_that_carries_no_symbol_bytes(
        storage: super::Storage,
        path: &str,
        holder: &[u8; 32],
        deleted: &[u8; 32],
        kept: &[u8; 32],
    ) {
        assert!(storage
            .bud_symbol_esis(holder, deleted, 0, 0, 3)
            .unwrap()
            .is_empty());
        assert_eq!(
            storage.bud_symbol_esis(holder, kept, 0, 0, 3).unwrap(),
            vec![0, 1, 2, 3]
        );
        let mut index_rows = 0;
        for row in storage.db.scan_prefix(super::BUD_ESI_PREFIX) {
            let (_, value) = row.unwrap();
            assert!(value.is_empty(), "an index row carries no symbol bytes");
            index_rows += 1;
        }
        assert_eq!(index_rows, 4, "only the kept object's symbols are indexed");

        // The scan does not touch the symbol rows: with them gone, the index
        // still answers.
        for row in storage.db.scan_prefix(super::BUD_SYMBOL_PREFIX) {
            let (key, value) = row.unwrap();
            storage.db.insert(key, &value[..1]).unwrap();
        }
        assert_eq!(
            storage.bud_symbol_esis(holder, kept, 0, 0, 3).unwrap(),
            vec![0, 1, 2, 3]
        );

        // A database from before the index: no index rows and no marker.
        for row in storage.db.scan_prefix(super::BUD_ESI_PREFIX) {
            storage.db.remove(row.unwrap().0).unwrap();
        }
        storage.db.remove(super::BUD_ESI_INDEX_MARKER).unwrap();
        storage.db.flush().unwrap();
        assert!(storage
            .bud_symbol_esis(holder, kept, 0, 0, 3)
            .unwrap()
            .is_empty());
        drop(storage);
        let rebuilt = super::Storage::new(path).expect("storage reopens");
        assert_eq!(
            rebuilt.bud_symbol_esis(holder, kept, 0, 0, 3).unwrap(),
            vec![0, 1, 2, 3]
        );
    }
}
