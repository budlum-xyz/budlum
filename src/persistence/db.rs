use crate::core::account::Account;
use crate::core::address::Address;
use crate::core::block::Block;
use crate::core::transaction::Transaction;
use crate::cross_domain::message::CrossDomainMessage;
use crate::cross_domain::BridgeState;
use crate::domain::{ConsensusDomain, DomainCommitment};
use crate::persistence::traits::{BlockchainStorage, DurableCommitBatch, SeenBlockMap};
use crate::settlement::GlobalBlockHeader;
use serde::{de::DeserializeOwned, Serialize};
use sled::Db;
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
    /// A test-only knob that makes the storage-economics
    /// persist fail for real, so the accounting paths' `?` propagation can
    /// be EXERCISED instead of grepped. Never set outside `cfg(test)`; no
    /// production behaviour reads it.
    #[cfg(test)]
    fail_economics_writes: std::sync::atomic::AtomicBool,
}

impl Clone for Storage {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            #[cfg(test)]
            fail_economics_writes: std::sync::atomic::AtomicBool::new(
                self.fail_economics_writes
                    .load(std::sync::atomic::Ordering::SeqCst),
            ),
        }
    }
}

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
        match sled::open(path.as_ref()) {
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

/// Version tag stored next to the storage registry row. Bump it when the row shape changes.
const STORAGE_REGISTRY_ROW_VERSION: u32 = 1;

impl Storage {
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn new(path: &str) -> std::io::Result<Self> {
        let db = sled_open_with_retry(path)?;
        let storage = Self {
            db,
            #[cfg(test)]
            fail_economics_writes: std::sync::atomic::AtomicBool::new(false),
        };
        storage.apply_migrations()?;
        storage.recover_interrupted_commit()?;
        Ok(storage)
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
    pub fn apply_migrations(&self) -> std::io::Result<()> {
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
            let restored = Self {
                db,
                #[cfg(test)]
                fail_economics_writes: std::sync::atomic::AtomicBool::new(false),
            };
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
    pub fn recover_interrupted_commit(&self) -> std::io::Result<()> {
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
            batch.remove(format!("QC_BLOB:{height}").as_bytes());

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

        // 1. Block
        let block_bytes = encode(&batch.block)?;
        b.insert(batch.block.hash.as_bytes(), block_bytes.as_slice());

        // 2. Height mapping
        let height_key = format!("HEIGHT:{}", batch.block.index);
        b.insert(height_key.as_bytes(), batch.block.hash.as_bytes());

        // 3. LAST tip hash
        b.insert(b"LAST", batch.block.hash.as_bytes());

        // 4. State root
        let state_key = format!("STATE_ROOT:{}", batch.block.index);
        b.insert(state_key.as_bytes(), batch.state_root.as_bytes());

        // 5. Canonical height
        b.insert(
            b"CANONICAL_HEIGHT",
            batch.block.index.to_string().as_bytes(),
        );

        // 6. Transaction indexes
        for tx in &batch.block.transactions {
            let tx_idx_key = format!("TX_IDX:{}", tx.hash);
            b.insert(
                tx_idx_key.as_bytes(),
                batch.block.index.to_string().as_bytes(),
            );
        }

        // 7. Finality Certificate
        if let Some(ref cert) = batch.finality_cert {
            let cert_key = format!("FINALITY_CERT:{}", batch.block.index);
            let cert_val = encode(cert)?;
            b.insert(cert_key.as_bytes(), cert_val.as_slice());
        }

        // 8. Global headers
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

        // 9. Bridge state. Every durable height gets a snapshot: a commit
        // that carries no new bridge state carries the live one forward, so
        // that a rollback from the next height finds the state that was valid
        // here. Without it, an interrupted commit at H+1 read the missing
        // `BRIDGE_STATE_AT:H` as "no bridge state" and deleted the live
        // `BRIDGE_STATE` that a commit at H had never touched.
        let at = format!("BRIDGE_STATE_AT:{}", batch.block.index);
        if let Some(ref bridge_state) = batch.bridge_state {
            let val = encode(bridge_state)?;
            b.insert(b"BRIDGE_STATE", val.as_slice());
            b.insert(at.as_bytes(), val.as_slice());
        } else if let Some(live) = self.db.get(b"BRIDGE_STATE")? {
            b.insert(at.as_bytes(), live);
        }

        // 10. Accounts
        for (pubkey, account) in &batch.accounts {
            let key = format!("ACCT:{pubkey}");
            let val = encode(account)?;
            b.insert(key.as_bytes(), val.as_slice());
        }

        // 11. Remove IN_PROGRESS_HEIGHT marker
        b.remove(b"IN_PROGRESS_HEIGHT");

        // Apply batch atomically and flush
        self.db.apply_batch(b)?;
        self.db.flush()?;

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

    /// Deletes the stored block at `height` and its index entry.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if deleting from the database fails.
    pub fn delete_block(&self, height: u64) -> std::io::Result<()> {
        let key = format!("HEIGHT:{height}");
        if let Some(hash_val) = self.db.get(key.as_bytes())? {
            let mut batch = sled::Batch::default();
            // The index rows of this block go with it. A row that already
            // points at another height was rewritten by a later block and
            // stays.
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
            batch.remove(format!("QC_BLOB:{height}").as_bytes());
            batch.remove(format!("WITNESS_PRUNED:{height}").as_bytes());
            self.db.apply_batch(batch)?;
            self.db.flush()?;
        }
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn save_qc_blob(
        &self,
        height: u64,
        blob: &crate::consensus::qc::QcBlob,
    ) -> std::io::Result<()> {
        use crate::consensus::qc::qc_blob_max_bytes;
        if blob.checkpoint_height != height
            || !blob.verify_merkle_root()
            || blob.pq_signatures.len() > 2048
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid QC blob",
            ));
        }
        let payload = blob
            .to_bytes()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if payload.len() > qc_blob_max_bytes(2048) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "QC blob exceeds storage limit",
            ));
        }
        // Distinguish new binary rows from pre-upgrade bincode rows. Never
        // guess the format by trying two parsers on a malformed new row.
        let mut val = b"BDLM_QC_BIN_V2\0".to_vec();
        val.extend_from_slice(&payload);
        let key = format!("QC_BLOB:{height}");
        self.db.insert(key.as_bytes(), val)?;
        self.db.flush()?;
        Ok(())
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_qc_blob(
        &self,
        height: u64,
    ) -> std::io::Result<Option<crate::consensus::qc::QcBlob>> {
        use crate::consensus::qc::{qc_blob_max_bytes, QcBlob};
        let key = format!("QC_BLOB:{height}");
        let Some(val) = self.db.get(key.as_bytes())? else {
            return Ok(None);
        };
        const MAGIC: &[u8] = b"BDLM_QC_BIN_V2\0";
        let max = qc_blob_max_bytes(2048);
        if val.len() > max + MAGIC.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "QC blob row exceeds storage limit",
            ));
        }
        let blob: QcBlob = if let Some(payload) = val.strip_prefix(MAGIC) {
            QcBlob::from_bytes(payload, 2048)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        } else {
            // Earlier releases persisted QcBlob with bincode. Restrict this
            // compatibility reader to those rows and bound its allocation.
            use bincode::Options;
            bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .with_limit(max as u64)
                .deserialize(&val)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?
        };
        if blob.checkpoint_height != height
            || blob.pq_signatures.len() > 2048
            || !blob.verify_merkle_root()
            || blob.validate_size(blob.pq_signatures.len()).is_err()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid stored QC blob",
            ));
        }
        Ok(Some(blob))
    }
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn delete_qc_blob(&self, height: u64) -> std::io::Result<()> {
        let key = format!("QC_BLOB:{height}");
        self.db.remove(key.as_bytes())?;
        self.db.flush()?;
        Ok(())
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
    /// Same shape as `save_qc_blob`: keyed by epoch, flushed on write.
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

    /// Persist a Handoff Certificate. Unlike a QC blob it has no
    /// TTL and is never pruned: it is the chain a light client follows.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when encoding or the write fails.
    /// exposed for: storage surface - the key-package door's readers land with the custody path.
    pub fn save_handoff_cert(
        &self,
        cert: &crate::consensus::handoff::HandoffCertificate,
    ) -> std::io::Result<()> {
        let key = format!("HANDOFF_CERT:{:020}", cert.epoch);
        self.db.insert(key.as_bytes(), encode(cert)?)?;
        self.db.flush()?;
        Ok(())
    }

    /// Every stored Handoff Certificate, oldest epoch first.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when the scan or a decode fails.
    /// WIRING: unwired - no caller in this tree yet; kept as a declared surface, and nothing depends on it until one arrives.
    pub fn load_handoff_certs(
        &self,
    ) -> std::io::Result<Vec<crate::consensus::handoff::HandoffCertificate>> {
        let mut out = Vec::new();
        for item in self.db.scan_prefix(b"HANDOFF_CERT:") {
            let (_, val) = item?;
            out.push(decode::<crate::consensus::handoff::HandoffCertificate>(
                &val,
            )?);
        }
        out.sort_by_key(|cert| cert.epoch);
        Ok(out)
    }

    /// Rebuild the Handoff Certificate chain from disk and verify every step.
    ///
    /// WIRING: exposed for node recovery tools that restore persisted handoff
    /// state. This is the restore half of `save_handoff_cert` / `load_handoff_certs`.
    /// A stored certificate is only evidence if it still
    /// verifies against the validator set its epoch names, so the walk pairs
    /// each certificate with the persisted snapshot of the same epoch and
    /// hands the whole chain to `follow_handoffs`.
    ///
    /// A certificate whose epoch has no persisted snapshot cannot be checked.
    /// The walk stops at the first such epoch and returns the chain it did
    /// verify, together with the epoch the caller may continue from. Refusing
    /// the whole load instead would turn one pruned snapshot into a node that
    /// cannot boot.
    ///
    /// WIRING: exposed for recovery clients that restore the verified chain.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when a scan fails, and a refused
    /// certificate as `InvalidData` when a stored step does not verify.
    pub fn restore_handoff_chain(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        chain_id: u64,
        start_epoch: u64,
        epoch_randomness: &dyn Fn(u64) -> [u8; 32],
    ) -> std::io::Result<(
        u64,
        Vec<crate::consensus::handoff::HandoffMember>,
        Vec<crate::consensus::handoff::HandoffCertificate>,
    )> {
        use crate::consensus::handoff::{
            follow_handoffs, from_snapshot, HandoffCertificate, HandoffMember,
        };
        let mut snapshots: std::collections::BTreeMap<u64, Vec<HandoffMember>> =
            std::collections::BTreeMap::new();
        for (epoch, snapshot) in self.load_validator_snapshots()? {
            snapshots.insert(epoch, from_snapshot(&snapshot));
        }
        let Some(trusted) = snapshots.get(&start_epoch).cloned() else {
            return Ok((start_epoch, Vec::new(), Vec::new()));
        };
        // A certificate hands over FROM its own epoch, so the step for epoch
        // `e` needs the set of `e` (which `verify_in` checks through the
        // outgoing digest) and the set of `e + 1` (which `follow_handoffs`
        // checks against `incoming_set`).
        let mut steps: Vec<(HandoffCertificate, Vec<HandoffMember>)> = Vec::new();
        let mut epoch = start_epoch;
        for cert in self.load_handoff_certs()? {
            if cert.epoch < epoch {
                continue;
            }
            if cert.epoch != epoch {
                break;
            }
            let Some(incoming) = snapshots.get(&epoch.saturating_add(1)) else {
                break;
            };
            steps.push((cert, incoming.clone()));
            epoch = epoch.saturating_add(1);
        }
        // `follow_handoffs` borrows its inputs for the length of the walk, so
        // the verified chain is collected after the borrow ends.
        follow_handoffs(
            registry,
            chain_id,
            start_epoch,
            &trusted,
            &steps,
            epoch_randomness,
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let verified: Vec<HandoffCertificate> = steps.into_iter().map(|(cert, _)| cert).collect();
        Ok((epoch, trusted, verified))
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

    /// Keep the archived deep lock at `height`: its open B.U.D. object, as
    /// `crate::settlement::deep_lock_archive` built it.
    ///
    /// # Errors
    ///
    /// The store's write error.
    pub fn save_deep_lock_object(&self, height: u64, object: &[u8]) -> std::io::Result<()> {
        let key = format!("LDF_DEEP_LOCK:{height}");
        self.db.insert(key.as_bytes(), object)?;
        self.db.flush()?;
        Ok(())
    }

    /// Every archived deep-lock object, by height. The archive rechecks each
    /// one when it takes it back.
    ///
    /// # Errors
    ///
    /// The store's read error.
    pub fn load_deep_lock_objects(
        &self,
    ) -> std::io::Result<std::collections::BTreeMap<u64, Vec<u8>>> {
        let mut out = std::collections::BTreeMap::new();
        for item in self.db.scan_prefix(b"LDF_DEEP_LOCK:") {
            let (key, val) = item?;
            let Some(height) = std::str::from_utf8(&key)
                .ok()
                .and_then(|k| k.strip_prefix("LDF_DEEP_LOCK:"))
                .and_then(|h| h.parse::<u64>().ok())
            else {
                continue;
            };
            out.insert(height, val.to_vec());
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
    /// WIRING: unwired - no caller in this tree yet; kept as a declared surface, and nothing depends on it until one arrives.
    pub fn save_storage_registry(
        &self,
        registry: &crate::domain::storage_deal::StorageRegistry,
    ) -> std::io::Result<()> {
        let val = encode(registry)?;
        self.db.insert(
            b"STORAGE_REGISTRY_VERSION",
            STORAGE_REGISTRY_ROW_VERSION.to_le_bytes().to_vec(),
        )?;
        self.db.insert(b"STORAGE_REGISTRY", val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    /// WIRING: unwired - no caller in this tree yet; kept as a declared surface, and nothing depends on it until one arrives.
    pub fn load_storage_registry(
        &self,
    ) -> std::io::Result<Option<crate::domain::storage_deal::StorageRegistry>> {
        if let Some(val) = self.db.get(b"STORAGE_REGISTRY")? {
            let version = self.db.get(b"STORAGE_REGISTRY_VERSION")?;
            let expected_version = STORAGE_REGISTRY_ROW_VERSION.to_le_bytes();
            // No tag means the row was written before the tag existed, which is
            // still the row this build writes: it must load, or every node that
            // ever persisted a registry refuses to boot after an upgrade. A row
            // that does carry a tag from another build is still refused.
            if version
                .as_deref()
                .is_some_and(|tag| tag != expected_version.as_slice())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "STORAGE_REGISTRY row has no matching version tag; a row from another build \
                     is refused",
                ));
            }
            // One shape only. A row written before the settled-ticket queue
            // used to be padded with an empty queue and accepted; the queue
            // is part of the registry root and decides when a ticket row is
            // dropped, so the padded node split from its peers at the first
            // retention cutoff. Such a row is reported, not repaired.
            let decoded =
                decode::<crate::domain::storage_deal::StorageRegistry>(&val).map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "STORAGE_REGISTRY row does not decode as the current StorageRegistry \
                             shape; a row from an older build cannot be loaded without changing \
                             the committed registry root, so it is refused: {error}"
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
    /// Arm/disarm the test-only persist failure.
    #[cfg(test)]
    #[allow(dead_code)] // armed by the economics persistence tests only.
    pub(crate) fn set_fail_economics_writes(&self, on: bool) {
        self.fail_economics_writes
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Persists the storage economics state snapshot.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if serialization or database writes fail.
    pub fn save_storage_economics_state(
        &self,
        snapshot: &crate::chain::blockchain::StorageEconomicsStateSnapshot,
    ) -> std::io::Result<()> {
        #[cfg(test)]
        if self
            .fail_economics_writes
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(std::io::Error::other(
                "injected storage-economics persist failure",
            ));
        }
        let val = encode(snapshot)?;
        self.db.insert(b"STORAGE_ECONOMICS_STATE", val)?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn load_storage_economics_state(
        &self,
    ) -> std::io::Result<Option<crate::chain::blockchain::StorageEconomicsStateSnapshot>> {
        if let Some(val) = self.db.get(b"STORAGE_ECONOMICS_STATE")? {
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
        if let Some(mut current_hash) = self.get_last_hash()? {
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
    pub fn delete_tx_index(&self, tx_hash: &str) -> std::io::Result<()> {
        let key = format!("TX_IDX:{tx_hash}");
        self.db.remove(key.as_bytes())?;
        Ok(())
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
                let producer = Address::from_hex(parts[0]).map_err(|e| e.clone())?;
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
        let height = self.get_canonical_height().map_err(|e| e.to_string())?;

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
    pub fn repair_index(&self) -> Result<(), String> {
        tracing::info!("Starting database index repair...");
        let last_hash = match self.get_last_hash() {
            Ok(Some(h)) => h,
            _ => return Err("Cannot repair: No tip found in DB".into()),
        };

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
            child_index = Some(block.index);
            let height_key = format!("HEIGHT:{}", block.index);
            self.db
                .insert(height_key.as_bytes(), block.hash.as_bytes())
                .map_err(|e| e.to_string())?;

            let state_key = format!("STATE_ROOT:{}", block.index);
            self.db
                .insert(state_key.as_bytes(), block.state_root.as_bytes())
                .map_err(|e| e.to_string())?;

            for tx in &block.transactions {
                let tx_idx_key = format!("TX_IDX:{}", tx.hash);
                self.db
                    .insert(tx_idx_key.as_bytes(), block.index.to_string().as_bytes())
                    .map_err(|e| e.to_string())?;
            }

            if block.index == 0 {
                self.db
                    .insert(b"CANONICAL_HEIGHT", b"0")
                    .map_err(|e| e.to_string())?;
            } else {
                let current_canonical = self.get_canonical_height().unwrap_or(0);
                if block.index > current_canonical {
                    self.save_canonical_height(block.index)
                        .map_err(|e| e.to_string())?;
                }
            }

            count += 1;
            if block.previous_hash == "0".repeat(64) || block.previous_hash.is_empty() {
                break;
            }
            current_hash = block.previous_hash;
        }
        tracing::info!("Repair complete. Re-indexed {count} blocks");
        Ok(())
    }

    fn content_key(cid: &crate::storage::content_id::ContentId) -> String {
        format!("CONTENT:{}", hex::encode(cid.0))
    }

    /// Store raw content bytes by their canonical `ContentId`.
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn put_content(
        &self,
        cid: &crate::storage::content_id::ContentId,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        let expected = crate::storage::content_id::ContentId::of(bytes);
        if &expected != cid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "content bytes do not match ContentId",
            ));
        }
        self.db.insert(Self::content_key(cid).as_bytes(), bytes)?;
        self.db.flush()?;
        Ok(())
    }

    /// Retrieve raw content bytes by `ContentId`.
    /// # Errors
    ///
    /// Propagates `std::io::Error` from the step that failed; its variants name the refused
    /// conditions.
    pub fn get_content(
        &self,
        cid: &crate::storage::content_id::ContentId,
    ) -> std::io::Result<Vec<u8>> {
        let bytes = self
            .db
            .get(Self::content_key(cid).as_bytes())?
            .map(|value| value.to_vec())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("content {cid} not found"),
                )
            })?;
        // The row is addressed by its hash; a row that no longer hashes to its
        // key is damage and must not be served as that content.
        if &crate::storage::content_id::ContentId::of(&bytes) != cid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("content {cid} does not match its stored bytes"),
            ));
        }
        Ok(bytes)
    }

    fn bud3_symbol_object_prefix(object: &[u8; 32]) -> [u8; 41] {
        let mut prefix = [0u8; 41];
        prefix[..9].copy_from_slice(b"BUD3_SYM:");
        prefix[9..41].copy_from_slice(object);
        prefix
    }

    fn bud3_symbol_key(object: &[u8; 32], holder: &[u8; 32], segment: u64, esi: u32) -> [u8; 85] {
        let mut key = [0u8; 85];
        key[..9].copy_from_slice(b"BUD3_SYM:");
        key[9..41].copy_from_slice(object);
        key[41..73].copy_from_slice(holder);
        key[73..81].copy_from_slice(&segment.to_be_bytes());
        key[81..85].copy_from_slice(&esi.to_be_bytes());
        key
    }

    /// Persist B.U.D. 3.0 verified symbol items (`VerifiedSymbolItem`) atomically under
    /// `(object, holder, segment, esi)` for node-local retrieval across restarts.
    ///
    /// # Errors
    ///
    /// Propagates serialization or `sled` batch persistence failures.
    pub fn put_bud3_verified_symbols(
        &self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        items: &[crate::storage::bud3::symbol_protocol::VerifiedSymbolItem],
    ) -> std::io::Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let mut batch = sled::Batch::default();
        for item in items {
            let key = Self::bud3_symbol_key(object, holder, segment, item.symbol.esi);
            let encoded = encode(item)?;
            batch.insert(key.as_slice(), encoded);
        }
        self.db.apply_batch(batch)?;
        self.db.flush()?;
        Ok(())
    }

    /// Load up to `count` (`<= MAX_SYMBOLS_PER_REQUEST`) stored `VerifiedSymbolItem` records
    /// for `(holder, object, segment)` starting at `first_esi` in ascending ESI order.
    /// Callers must re-verify proofs against live consensus `Bud3Registry` state before serving.
    ///
    /// # Errors
    ///
    /// Refuses corrupted/un-decodable entries or `sled` I/O errors.
    pub fn get_bud3_verified_symbols(
        &self,
        holder: &[u8; 32],
        object: &[u8; 32],
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> std::io::Result<Vec<crate::storage::bud3::symbol_protocol::VerifiedSymbolItem>> {
        let capped = count.min(crate::storage::bud3::symbol_protocol::MAX_SYMBOLS_PER_REQUEST);
        if capped == 0 {
            return Ok(Vec::new());
        }
        let last_inclusive = first_esi.saturating_add(capped - 1);
        let start = Self::bud3_symbol_key(object, holder, segment, first_esi);
        let end = Self::bud3_symbol_key(object, holder, segment, last_inclusive);
        let mut out = Vec::new();
        for row in self.db.range(start.as_slice()..=end.as_slice()) {
            let (_key, val) = row?;
            let item: crate::storage::bud3::symbol_protocol::VerifiedSymbolItem = decode(&val)?;
            out.push(item);
        }
        Ok(out)
    }

    /// Delete all locally persisted B.U.D. 3.0 symbols for `object` (for example after
    /// tombstone/expiry cleanup) and return the number of keys removed.
    ///
    /// # Errors
    ///
    /// Propagates `sled` scan/batch removal failures.
    pub fn delete_bud3_object_symbols(&self, object: &[u8; 32]) -> std::io::Result<usize> {
        let prefix = Self::bud3_symbol_object_prefix(object);
        let mut batch = sled::Batch::default();
        let mut deleted = 0usize;
        for row in self.db.scan_prefix(prefix) {
            let (key, _) = row?;
            batch.remove(key);
            deleted = deleted.saturating_add(1);
        }
        if deleted > 0 {
            self.db.apply_batch(batch)?;
            self.db.flush()?;
        }
        Ok(deleted)
    }

    /// Return distinct B.U.D. 3.0 object keys with locally persisted symbols
    /// in `sled` in `O(distinct_objects)` time via `get_gt` key skips.
    ///
    /// # Errors
    ///
    /// Propagates `sled` I/O errors.
    pub fn list_bud3_symbol_objects(&self) -> std::io::Result<Vec<[u8; 32]>> {
        let mut next_start = b"BUD3_SYM:".to_vec();
        let mut out = Vec::new();
        while let Some((k, _)) = self.db.get_gt(&next_start)? {
            if !k.starts_with(b"BUD3_SYM:") || k.len() < 41 {
                break;
            }
            let mut obj = [0u8; 32];
            obj.copy_from_slice(&k[9..41]);
            out.push(obj);
            let mut end_prefix = Self::bud3_symbol_object_prefix(&obj).to_vec();
            end_prefix.extend_from_slice(&[0xffu8; 44]);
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

    fn delete_block(&self, height: u64) -> std::io::Result<()> {
        Self::delete_block(self, height)
    }

    fn save_qc_blob(
        &self,
        height: u64,
        blob: &crate::consensus::qc::QcBlob,
    ) -> std::io::Result<()> {
        Self::save_qc_blob(self, height, blob)
    }

    fn get_qc_blob(&self, height: u64) -> std::io::Result<Option<crate::consensus::qc::QcBlob>> {
        Self::get_qc_blob(self, height)
    }

    fn delete_qc_blob(&self, height: u64) -> std::io::Result<()> {
        Self::delete_qc_blob(self, height)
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

    fn save_storage_economics_state(
        &self,
        snapshot: &crate::chain::blockchain::StorageEconomicsStateSnapshot,
    ) -> std::io::Result<()> {
        Self::save_storage_economics_state(self, snapshot)
    }

    fn load_storage_economics_state(
        &self,
    ) -> std::io::Result<Option<crate::chain::blockchain::StorageEconomicsStateSnapshot>> {
        Self::load_storage_economics_state(self)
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

    fn delete_tx_index(&self, tx_hash: &str) -> std::io::Result<()> {
        Self::delete_tx_index(self, tx_hash)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::account::Account;
    use crate::core::address::Address;
    use crate::core::block::Block;
    use tempfile::tempdir;

    /// The loop a restarting node runs. Certificates and validator snapshots
    /// are written at the epoch boundary, the process goes away, and the chain
    /// is rebuilt from disk without trusting a byte of it.
    #[test]
    fn a_stored_handoff_chain_survives_a_restart_and_verifies() {
        use crate::chain::finality::{ValidatorEntry, ValidatorSetSnapshot};
        use crate::consensus::handoff::{from_snapshot, HandoffCertificate};

        // Two epochs of a one-validator chain: epoch 4 hands the set to epoch
        // 5, and the stake changes, so the two set digests differ and a
        // certificate that named the wrong one would fail.
        let key = crate::crypto::primitives::PqKeyPair::generate();
        let mut entry = ValidatorEntry {
            address: Address::from([9u8; 32]),
            stake: 10,
            bls_public_key: vec![1; 48],
            pop_signature: vec![2; 96],
            pq_public_key: key.public_key_bytes().to_vec(),
        };
        let snapshot = |epoch: u64, entry: &ValidatorEntry| ValidatorSetSnapshot {
            epoch,
            validators: vec![entry.clone()],
            set_hash: String::new(),
            total_stake: entry.stake,
        };
        let epoch4 = snapshot(4, &entry);
        entry.stake = 20;
        let epoch5 = snapshot(5, &entry);

        let outgoing = from_snapshot(&epoch4);
        let incoming = from_snapshot(&epoch5);
        let mut cert = HandoffCertificate::unsigned(7, 4, &outgoing, &incoming, [3; 32]);
        let signature = key
            .sign(crate::crypto::ctx::HANDOFF_V1, &cert.signing_message())
            .expect("signs");
        cert.insert_signature(0, signature);

        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        {
            let storage = Storage::new(path).unwrap();
            storage.save_validator_snapshot(4, &epoch4).unwrap();
            storage.save_validator_snapshot(5, &epoch5).unwrap();
            storage.save_handoff_cert(&cert).unwrap();
        }

        let reopened = Storage::new(path).unwrap();
        let registry = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let (reached, trusted, verified) = reopened
            .restore_handoff_chain(&registry, 7, 4, &|_| [3; 32])
            .unwrap();
        assert_eq!(
            reached, 5,
            "the walk reaches the epoch the certificate names"
        );
        assert_eq!(trusted.len(), 1, "the trusted set is the one of epoch 4");
        assert_eq!(verified.len(), 1, "exactly the stored certificate verifies");
        assert_eq!(verified[0].incoming_set, cert.incoming_set);
    }

    /// A stored certificate whose randomness is not the epoch's is refused on
    /// restore. Persistence is not trust.
    #[test]
    fn a_stored_handoff_chain_with_the_wrong_randomness_is_refused() {
        use crate::chain::finality::{ValidatorEntry, ValidatorSetSnapshot};
        use crate::consensus::handoff::{from_snapshot, HandoffCertificate};

        let key = crate::crypto::primitives::PqKeyPair::generate();
        let entry = ValidatorEntry {
            address: Address::from([9u8; 32]),
            stake: 10,
            bls_public_key: vec![1; 48],
            pop_signature: vec![2; 96],
            pq_public_key: key.public_key_bytes().to_vec(),
        };
        let snap = |epoch: u64| ValidatorSetSnapshot {
            epoch,
            validators: vec![entry.clone()],
            set_hash: String::new(),
            total_stake: entry.stake,
        };
        let (e4, e5) = (snap(4), snap(5));
        let outgoing = from_snapshot(&e4);
        let incoming = from_snapshot(&e5);
        let mut cert = HandoffCertificate::unsigned(7, 4, &outgoing, &incoming, [3; 32]);
        let signature = key
            .sign(crate::crypto::ctx::HANDOFF_V1, &cert.signing_message())
            .expect("signs");
        cert.insert_signature(0, signature);

        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        storage.save_validator_snapshot(4, &e4).unwrap();
        storage.save_validator_snapshot(5, &e5).unwrap();
        storage.save_handoff_cert(&cert).unwrap();

        let registry = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        assert!(
            storage
                .restore_handoff_chain(&registry, 7, 4, &|_| [0xFF; 32])
                .is_err(),
            "a certificate whose randomness is not the epochs must not restore"
        );
    }

    /// Two rules, and the difference between them is what keeps an upgraded
    /// node booting: a row with NO tag is the legacy row this build still
    /// writes and must load; a row with a FOREIGN tag is refused.
    #[test]
    fn qc_blob_binary_storage_and_legacy_bincode_are_readable() {
        use crate::consensus::qc::{PqSignatureEntry, QcBlob};
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let blob = QcBlob::new(
            3,
            100,
            "checkpoint".into(),
            vec![PqSignatureEntry {
                validator_index: 0,
                validator_address: "validator".into(),
                pq_signature: vec![4; 3309],
            }],
        );
        storage.save_qc_blob(100, &blob).unwrap();
        let bytes = storage.db().get(b"QC_BLOB:100").unwrap().unwrap();
        assert!(bytes.starts_with(b"BDLM_QC_BIN_V2\0"));
        assert_eq!(
            storage
                .get_qc_blob(100)
                .unwrap()
                .unwrap()
                .to_bytes()
                .unwrap(),
            blob.to_bytes().unwrap()
        );

        storage
            .db()
            .insert(b"QC_BLOB:100", bincode::serialize(&blob).unwrap())
            .unwrap();
        assert_eq!(
            storage
                .get_qc_blob(100)
                .unwrap()
                .unwrap()
                .to_bytes()
                .unwrap(),
            blob.to_bytes().unwrap()
        );
        storage.save_qc_blob(100, &blob).unwrap();
        assert!(storage.get_qc_blob(99).unwrap().is_none());
    }

    #[test]
    fn qc_blob_storage_rejects_corruption_and_cross_height_rows() {
        use crate::consensus::qc::{PqSignatureEntry, QcBlob};
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let mut blob = QcBlob::new(
            3,
            100,
            "checkpoint".into(),
            vec![PqSignatureEntry {
                validator_index: 0,
                validator_address: "validator".into(),
                pq_signature: vec![4; 3309],
            }],
        );
        assert_eq!(
            storage.save_qc_blob(99, &blob).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        blob.merkle_root = "bad".into();
        assert_eq!(
            storage.save_qc_blob(100, &blob).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        blob.merkle_root = QcBlob::compute_merkle_root(&blob.pq_signatures);
        let mut binary = b"BDLM_QC_BIN_V2\0".to_vec();
        binary.extend_from_slice(&blob.to_bytes().unwrap());
        storage.db().insert(b"QC_BLOB:99", binary.clone()).unwrap();
        assert_eq!(
            storage.get_qc_blob(99).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        binary.pop();
        storage.db().insert(b"QC_BLOB:100", binary).unwrap();
        assert_eq!(
            storage.get_qc_blob(100).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    /// A storage registry row written before the tag existed still loads; a
    /// tag from another build is still refused.
    #[test]
    fn a_storage_registry_row_from_before_the_tag_still_loads() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let registry = crate::domain::storage_deal::StorageRegistry::default();
        storage.save_storage_registry(&registry).unwrap();
        assert!(storage.load_storage_registry().unwrap().is_some());

        // No tag at all: written before the tag existed. It must load - every
        // database persisted by the previous release looks like this, and
        // refusing it left those nodes unable to start.
        storage.db().remove(b"STORAGE_REGISTRY_VERSION").unwrap();
        assert!(
            storage.load_storage_registry().unwrap().is_some(),
            "a row from before the tag existed still loads"
        );

        // A tag from another build is still refused.
        storage
            .db()
            .insert(
                b"STORAGE_REGISTRY_VERSION",
                &(STORAGE_REGISTRY_ROW_VERSION.wrapping_add(1)).to_le_bytes(),
            )
            .unwrap();
        let err = storage.load_storage_registry().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn get_content_refuses_a_row_that_no_longer_hashes_to_its_key() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let cid = crate::storage::content_id::ContentId::of(b"hello");
        storage.put_content(&cid, b"hello").unwrap();
        assert_eq!(storage.get_content(&cid).unwrap(), b"hello");
        storage
            .db()
            .insert(Storage::content_key(&cid).as_bytes(), b"tampered")
            .unwrap();
        let err = storage.get_content(&cid).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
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
            })
            .unwrap();

        let mut block2 = Block::new(2, block1.hash.clone(), vec![]);
        block2.hash = block2.calculate_hash();
        storage
            .commit_durable_batch(&DurableCommitBatch {
                block: block2.clone(),
                state_root: "s2".into(),
                finality_cert: None,
                global_headers: vec![],
                bridge_state: None,
                accounts: vec![],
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
    fn content_store_roundtrip_and_rejects_wrong_cid() {
        let dir = tempdir().unwrap();
        let storage = Storage::new(dir.path().to_str().unwrap()).unwrap();
        let bytes = b"B.U.D. local blob";
        let cid = crate::storage::content_id::ContentId::of(bytes);

        storage.put_content(&cid, bytes).unwrap();
        assert_eq!(storage.get_content(&cid).unwrap(), bytes);

        let wrong = crate::storage::content_id::ContentId([0xFF; 32]);
        let error = storage.put_content(&wrong, bytes).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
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
        use crate::settlement::GlobalBlockHeader;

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
            bud_root: [0u8; 32],
            module_tree_root: [0u8; 32],
            ldf_root: None,
            prev_ldf_root: None,
            final_height: 0,
            finality_policy_id: crate::ldf::policy::FINALITY_POLICY_LDF_V1,
            lane_set_roots: None,
            deep_lock_digest: None,
            echo_root: None,
            sidecar_hash: None,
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
    fn bud3_verified_symbols_persist_across_reopen_and_delete_by_object() {
        use crate::storage::bud3::custody::symbol_leaf;
        use crate::storage::bud3::limits::{Bud3Limits, Profile};
        use crate::storage::bud3::pipeline::prepare_public_upload;
        use crate::storage::bud3::symbol_protocol::{
            build_symbol_range_response, SymbolRangeRequest,
        };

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
            b"persisted bud3 payload a",
            &profile,
            &Bud3Limits::default(),
            4,
        )
        .unwrap();
        let up_b = prepare_public_upload(
            b"persisted bud3 payload b",
            &profile,
            &Bud3Limits::default(),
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
            .put_bud3_verified_symbols(&holder, &obj_a, 0, &items_a)
            .unwrap();
        storage
            .put_bud3_verified_symbols(&holder, &obj_b, 0, &items_b)
            .unwrap();
        drop(storage);

        let reopened = super::Storage::new(path).expect("storage reopens");
        let got_a = reopened
            .get_bud3_verified_symbols(&holder, &obj_a, 0, 1, 2)
            .unwrap();
        assert_eq!(got_a.len(), 2);
        assert_eq!(got_a[0].symbol.esi, 1);
        assert_eq!(got_a[1].symbol.esi, 2);
        assert_eq!(reopened.delete_bud3_object_symbols(&obj_a).unwrap(), 4);
        assert!(reopened
            .get_bud3_verified_symbols(&holder, &obj_a, 0, 0, 4)
            .unwrap()
            .is_empty());
        assert_eq!(
            reopened
                .get_bud3_verified_symbols(&holder, &obj_b, 0, 0, 4)
                .unwrap()
                .len(),
            4
        );
    }
}
