use crate::chain::finality::FinalityCert;
use crate::core::account::AccountState;
use crate::core::address::Address;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub height: u64,
    pub block_hash: String,
    pub chain_id: u64,
    pub created_at: u128,
    pub balances: HashMap<Address, u64>,
    pub nonces: HashMap<Address, u64>,
    pub finalized_height: u64,
    pub finalized_hash: String,
    pub validators: HashMap<Address, crate::core::account::Validator>,
    pub snapshot_hash: String,
    /// 0 for blobs written before entry counts were hashed, 1 afterwards.
    /// A missing field reads as 0, so an old blob verifies against its own digest.
    #[serde(default)]
    pub digest_version: u8,
}
/// Digest version that prefixes every variable-length run with its entry count.
const COUNTED_DIGEST_VERSION: u8 = 1;

/// Stand-in bytes used when a snapshot value cannot be serialized.
///
/// The previous `expect`s argued, correctly, that folding a failure into empty
/// bytes would let two different states hash alike - a fork with no error
/// anywhere. A distinct non-empty marker keeps that collision from happening
/// without the panic: these are plain data types whose serialization cannot
/// fail, and a state root is computed by every node, so aborting on it would
/// stop the whole set rather than one node.
const SNAPSHOT_SERIALIZE_FAILED: &[u8] = b"budlum/serialize-failed/snapshot";

impl StateSnapshot {
    pub fn from_state(
        height: u64,
        block_hash: String,
        chain_id: u64,
        account_state: &AccountState,
        finalized_height: u64,
        finalized_hash: String,
    ) -> Self {
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let balances = account_state.get_all_balances();
        let nonces = account_state.get_all_nonces();
        let validators = account_state.validators.clone().into_iter().collect();
        let mut snapshot = Self {
            height,
            block_hash,
            chain_id,
            created_at,
            balances,
            nonces,
            finalized_height,
            finalized_hash,
            validators,
            snapshot_hash: String::new(),
            digest_version: COUNTED_DIGEST_VERSION,
        };
        snapshot.snapshot_hash = snapshot.calculate_hash();
        snapshot
    }
    fn calculate_hash(&self) -> String {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(self.height.to_le_bytes());
        hasher.update(self.block_hash.as_bytes());
        hasher.update(self.chain_id.to_le_bytes());
        let counted = self.digest_version >= COUNTED_DIGEST_VERSION;
        if counted {
            hasher.update((self.balances.len() as u64).to_le_bytes());
        }
        let mut balance_keys: Vec<_> = self.balances.keys().collect();
        balance_keys.sort();
        for key in balance_keys {
            hasher.update(key.0);
            hasher.update(self.balances[key].to_le_bytes());
        }
        if counted {
            hasher.update((self.nonces.len() as u64).to_le_bytes());
        }
        let mut nonce_keys: Vec<_> = self.nonces.keys().collect();
        nonce_keys.sort();
        for key in nonce_keys {
            hasher.update(key.0);
            hasher.update(self.nonces[key].to_le_bytes());
        }
        if counted {
            hasher.update((self.validators.len() as u64).to_le_bytes());
        }
        let mut validator_keys: Vec<_> = self.validators.keys().collect();
        validator_keys.sort();
        for key in validator_keys {
            hasher.update(key.0);
            let v = &self.validators[key];
            hasher.update(v.stake.to_le_bytes());
            hasher.update([u8::from(v.active)]);
            hasher.update([u8::from(v.slashed)]);
            hasher.update([u8::from(v.jailed)]);
            hasher.update(v.jail_until.to_le_bytes());
            // Length-prefixed; see `crate::crypto::key_set_preimage` for the
            // re-splitting collision the raw concatenation allowed.
            crate::crypto::key_set_preimage::update_consensus_keys_sha3(
                &mut hasher,
                &v.bls_public_key,
                &v.pop_signature,
                &v.lane_key,
            );
        }
        hasher.update(self.finalized_height.to_le_bytes());
        hasher.update(self.finalized_hash.as_bytes());
        hex::encode(hasher.finalize())
    }
    #[must_use]
    pub fn verify(&self) -> bool {
        self.snapshot_hash == self.calculate_hash()
    }
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        // Fail-fast instead of silently serializing to empty bytes (a
        // Corrupt persistence blob is worse than a panic). StateSnapshot is a
        // Plain data type; a failure here is a deterministic bug.
        serde_json::to_vec(self).unwrap_or_else(|_| SNAPSHOT_SERIALIZE_FAILED.to_vec())
    }
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        // The disk-read path enforces MAX_SNAPSHOT_BYTES; a snapshot handed
        // to this entry point directly (remote sync, tests, imports) must
        // not skip that ceiling, or the parse allocates on trust.
        if data.len() as u64 > crate::core::bounded_read::MAX_SNAPSHOT_BYTES {
            return Err(format!(
                "snapshot exceeds the {} byte ceiling",
                crate::core::bounded_read::MAX_SNAPSHOT_BYTES
            ));
        }
        serde_json::from_slice(data).map_err(|e| format!("Failed to parse snapshot: {e}"))
    }
    // `size` and `chunk` were deleted. No caller in the
    // tree and no entry in any baseline; a paged-transfer API that exists only
    // as a public name is an unowned attack surface (the chunking a snapshot
    // actually ships is the wire protocol's, not this method's).
}
/// Snapshots kept behind the newest usable one.
const SPARE_SNAPSHOTS: usize = 2;
/// Snapshot files that may pile up before a commit looks for what can go.
const PRUNE_AT_SNAPSHOTS: usize = 8;

#[derive(Clone)]
pub struct PruningManager {
    pub min_blocks_to_keep: u64,
    pub snapshot_interval: u64,
    pub snapshot_dir: String,
    /// Archive nodes keep full block history; when set, no caller (RPC or
    /// internal) may prune anything. Only meaningful together with the
    /// pruning feature flag.
    pub archive_mode: bool,
}
impl PruningManager {
    #[must_use]
    pub fn new(min_blocks: u64, snapshot_interval: u64, snapshot_dir: String) -> Self {
        Self {
            min_blocks_to_keep: min_blocks,
            snapshot_interval,
            snapshot_dir,
            archive_mode: false,
        }
    }

    /// Sets archive mode at construction time: with `enabled` the node keeps
    /// every block body, and [`Self::released_through`] releases none whatever
    /// a caller asks for.
    #[must_use]
    pub fn with_archive_mode(mut self, enabled: bool) -> Self {
        self.archive_mode = enabled;
        self
    }
    #[must_use]
    pub fn should_create_snapshot(&self, height: u64) -> bool {
        height > 0 && height.is_multiple_of(self.snapshot_interval)
    }
    /// The height through which block bodies are past the retention of this
    /// node, for a chain whose newest block is `tip`. `0` is none.
    ///
    /// A caller may ask to `keep` more than the configured retention, never
    /// less: an operator request must not weaken the policy the node was
    /// started with. An archive node keeps everything, whatever is asked.
    ///
    /// This is one bound of several. The others (finality, the snapshot a
    /// start resumes from) belong to the chain, which knows them.
    #[must_use]
    pub fn released_through(&self, tip: u64, keep: u64) -> u64 {
        if self.archive_mode {
            return 0;
        }
        tip.saturating_sub(self.min_blocks_to_keep.max(keep))
    }

    /// The heights the snapshot directory holds a file for, newest first.
    fn snapshot_heights(&self) -> Vec<u64> {
        let Ok(entries) = std::fs::read_dir(&self.snapshot_dir) else {
            return Vec::new();
        };
        let mut heights: Vec<u64> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|e| e == "json"))
            .filter_map(|path| get_snapshot_height(&path))
            .collect();
        heights.sort_unstable_by_key(|height| std::cmp::Reverse(*height));
        heights.dedup();
        heights
    }

    fn snapshot_path(&self, height: u64) -> std::path::PathBuf {
        std::path::Path::new(&self.snapshot_dir).join(format!("snapshot_{height}.json"))
    }

    /// Whether enough snapshot files piled up for a commit to look for what can
    /// go. Looking reads a whole snapshot back, too much for every new one.
    #[must_use]
    pub fn prune_is_due(&self) -> bool {
        self.snapshot_heights().len() > PRUNE_AT_SNAPSHOTS
    }

    /// The oldest snapshot worth its disk when `newest` bounds the ones a
    /// start would use: that one, or the last of the [`SPARE_SNAPSHOTS`] behind
    /// it, which are kept in case a newer file is damaged later.
    #[must_use]
    pub fn oldest_kept_snapshot(&self, newest: u64) -> Option<u64> {
        self.snapshot_heights()
            .into_iter()
            .filter(|height| *height <= newest)
            .take(SPARE_SNAPSHOTS.saturating_add(1))
            .last()
    }

    /// Delete the snapshot files below `oldest`.
    ///
    /// Every snapshot used to stay on disk for good, and each one is the whole
    /// state, written every `snapshot_interval` blocks. The files a reorg set
    /// aside go with them; a damaged one stays for the operator to look at.
    pub fn remove_snapshots_below(&self, oldest: u64) {
        let Ok(entries) = std::fs::read_dir(&self.snapshot_dir) else {
            return;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            if removable_snapshot_height(&path).is_none_or(|height| height >= oldest) {
                continue;
            }
            if let Err(e) = std::fs::remove_file(&path) {
                tracing::warn!("Old snapshot {} was not removed: {e}", path.display());
            }
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn quarantine_snapshots_above_height(&self, max_height: u64) -> Result<usize, String> {
        use std::fs;
        use std::path::Path;
        let dir = Path::new(&self.snapshot_dir);
        if !dir.exists() {
            return Ok(0);
        }
        let mut quarantined = 0usize;
        for entry in fs::read_dir(dir).map_err(|e| format!("Failed to read snapshot dir: {e}"))? {
            let entry = entry.map_err(|e| format!("Failed to read snapshot entry: {e}"))?;
            let path = entry.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            let Some(height) = get_snapshot_height(&path) else {
                continue;
            };
            if height > max_height {
                let mut quarantine_path = path.clone();
                quarantine_path.set_extension("json.reorg");
                if Path::new(&quarantine_path).exists() {
                    let mut n = 1u64;
                    loop {
                        let candidate = path.with_extension(format!("json.reorg.{n}"));
                        if !candidate.exists() {
                            quarantine_path = candidate;
                            break;
                        }
                        n = n.saturating_add(1);
                    }
                }
                fs::rename(&path, &quarantine_path).map_err(|e| {
                    format!(
                        "Failed to quarantine stale snapshot {} -> {}: {e}",
                        path.display(),
                        quarantine_path.display()
                    )
                })?;
                quarantined += 1;
            }
        }
        Ok(quarantined)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn save_snapshot(&self, snapshot: &StateSnapshot) -> Result<(), String> {
        use std::fs;
        use std::path::Path;
        let dir = Path::new(&self.snapshot_dir);
        if !dir.exists() {
            fs::create_dir_all(dir).map_err(|e| format!("Failed to create snapshot dir: {e}"))?;
        }
        let filename = format!("snapshot_{}.json", snapshot.height);
        let path = dir.join(filename);
        let data = serde_json::to_string_pretty(snapshot)
            .map_err(|e| format!("Failed to serialize snapshot: {e}"))?;
        fs::write(&path, data).map_err(|e| format!("Failed to write snapshot: {e}"))?;
        println!(
            "Snapshot saved: {} ({} accounts)",
            path.display(),
            snapshot.balances.len()
        );
        Ok(())
    }
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn load_latest_snapshot(&self) -> Result<Option<StateSnapshot>, String> {
        use std::fs;
        use std::path::Path;
        let dir = Path::new(&self.snapshot_dir);
        if !dir.exists() {
            return Ok(None);
        }
        let mut snapshots: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("Failed to read snapshot dir: {e}"))?
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|e| e == "json"))
            .collect();
        if snapshots.is_empty() {
            return Ok(None);
        }
        // Numerical sort by height
        snapshots.sort_by_key(|entry| {
            std::cmp::Reverse(get_snapshot_height(&entry.path()).unwrap_or(0))
        });
        // Repair (2026-07-19): single-shot loading removed -
        // a corrupt candidate goes to quarantine and the NEXT older candidate is tried; V2-schema
        // files ("schema_version") are DISCARDED without quarantine in the v1 probe
        // (cross-schema shadowing fixed: a valid V2 is no longer destroyed).
        let mut quarantined_any = false;
        for entry in &snapshots {
            let path = entry.path();
            // Bounded: a snapshot directory is a directory, so the size of
            // this allocation is decided by whatever placed the file there.
            // An oversized candidate is skipped like an unreadable one - the
            // next older snapshot is tried, which is what this loop already
            // does for corruption.
            let data = match crate::core::bounded_read::read_to_string_bounded(
                &path,
                crate::core::bounded_read::MAX_SNAPSHOT_BYTES,
            ) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("V1 snapshot candidate skipped: {e}");
                    continue;
                }
            };
            if data.contains("\"schema_version\"") {
                tracing::warn!(
                    "V1 loader skips a V2-schema file (NO quarantine): {}",
                    path.display()
                );
                continue;
            }
            let snapshot: StateSnapshot = match serde_json::from_str(&data) {
                Ok(s) => s,
                Err(e) => {
                    let mut quarantine_path = path.clone();
                    quarantine_path.set_extension("json.corrupted");
                    let _ = fs::rename(&path, &quarantine_path);
                    quarantined_any = true;
                    tracing::error!(
                        "Corrupt V1 snapshot quarantined, trying the older candidate: {} ({e})",
                        path.display()
                    );
                    continue;
                }
            };
            if !snapshot.verify() {
                let mut quarantine_path = path.clone();
                quarantine_path.set_extension("json.corrupted");
                let _ = fs::rename(&path, &quarantine_path);
                quarantined_any = true;
                tracing::error!(
                    "Integrity-broken V1 snapshot quarantined, trying the older candidate: {}",
                    path.display()
                );
                continue;
            }
            println!("Loaded snapshot at height {}", snapshot.height);
            return Ok(Some(snapshot));
        }
        if quarantined_any {
            return Err("All V1 snapshot candidates are corrupt (quarantined)".to_string());
        }
        Ok(None)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn save_snapshot_v2(&self, snapshot: &StateSnapshotV2) -> Result<(), String> {
        use std::fs::{self, File};
        use std::io::Write as _;
        use std::path::Path;
        let dir = Path::new(&self.snapshot_dir);
        if !dir.exists() {
            fs::create_dir_all(dir).map_err(|e| format!("Failed to create snapshot dir: {e}"))?;
        }
        let tmp_filename = format!(".snapshot_{}.json.tmp", snapshot.height);
        let path = self.snapshot_path(snapshot.height);
        let tmp_path = dir.join(tmp_filename);
        // Compact: the indented form was several times the size of the state
        // it held, and the reader has a size ceiling.
        let data = serde_json::to_vec(snapshot)
            .map_err(|e| format!("Failed to serialize snapshot v2: {e}"))?;
        // A file this node refuses to read back is not a snapshot. Written
        // anyway, it looked like one to everything that only counts files.
        if data.len() as u64 > crate::core::bounded_read::MAX_SNAPSHOT_BYTES {
            return Err(format!(
                "Snapshot v2 at height {} is {} bytes, over the {} bytes a start reads",
                snapshot.height,
                data.len(),
                crate::core::bounded_read::MAX_SNAPSHOT_BYTES
            ));
        }
        let written = File::create(&tmp_path)
            .and_then(|mut file| {
                file.write_all(&data)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&tmp_path, &path));
        if let Err(e) = written {
            // Nothing reads a partial file again, and on a full disk it is
            // part of the problem.
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to write snapshot v2: {e}"));
        }
        sync_directory(dir)?;
        println!(
            "Snapshot V2 saved: {} ({} accounts)",
            path.display(),
            snapshot.balances.len()
        );
        Ok(())
    }

    /// The newest readable V2 snapshot at or below `at_most`.
    ///
    /// A damaged file is renamed and the next older one is tried. A V1 file, a
    /// file of another release and one over the size ceiling are left alone.
    ///
    /// # Errors
    ///
    /// Every candidate was damaged.
    pub fn load_latest_snapshot_v2(&self, at_most: u64) -> Result<Option<StateSnapshotV2>, String> {
        let mut damaged = false;
        for height in self.snapshot_heights() {
            if height > at_most {
                continue;
            }
            match self.read_snapshot_v2(height) {
                Ok(Some(snapshot)) => {
                    println!("Loaded snapshot V2 at height {}", snapshot.height);
                    return Ok(Some(snapshot));
                }
                Ok(None) => {}
                Err(reason) => {
                    let path = self.snapshot_path(height);
                    let mut quarantine_path = path.clone();
                    quarantine_path.set_extension("json.corrupted");
                    let _ = std::fs::rename(&path, &quarantine_path);
                    damaged = true;
                    tracing::error!(
                        "V2 snapshot quarantined, trying the older candidate: {} ({reason})",
                        path.display()
                    );
                }
            }
        }
        if damaged {
            return Err("All V2 snapshot candidates are corrupt (quarantined)".to_string());
        }
        Ok(None)
    }

    /// The V2 snapshot file of `height`: `None` when the file is not this
    /// loader's to judge, an error when it is damaged.
    fn read_snapshot_v2(&self, height: u64) -> Result<Option<StateSnapshotV2>, String> {
        let path = self.snapshot_path(height);
        // Bounded, for the same reason as the V1 probe above.
        let data = match crate::core::bounded_read::read_to_string_bounded(
            &path,
            crate::core::bounded_read::MAX_SNAPSHOT_BYTES,
        ) {
            Ok(data) => data,
            Err(e) => {
                tracing::warn!("V2 snapshot candidate skipped: {e}");
                return Ok(None);
            }
        };
        // A V1 file or a file from a newer release is not corrupt. Skip it
        // without quarantine so the V1 fallback and a newer binary can
        // still read it.
        if let Some(reason) = v2_loader_skip_reason(&data) {
            tracing::warn!("V2 loader skips {} ({reason})", path.display());
            return Ok(None);
        }
        let snapshot: StateSnapshotV2 =
            serde_json::from_str(&data).map_err(|e| format!("it does not parse: {e}"))?;
        if !snapshot.verify() {
            return Err("it does not match its own digest".into());
        }
        // The callers walk down by height. A file that says another one than
        // its name would make them ask for the same file again.
        if snapshot.height != height {
            return Err(format!("it is a snapshot of height {}", snapshot.height));
        }
        Ok(Some(snapshot))
    }
}

/// Make a rename in `dir` durable. The file's own sync does not cover the
/// directory entry that names it.
fn sync_directory(dir: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|e| format!("Failed to sync the snapshot directory: {e}"))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Why the V2 startup loader must leave a candidate file alone, if it must.
///
/// A file with no `schema_version` is a V1 snapshot; a file whose version is
/// outside the supported window comes from another release. Neither is
/// corrupt. A file that does not parse, or whose version is not a number, is
/// not skipped here: the caller quarantines it.
fn v2_loader_skip_reason(data: &str) -> Option<String> {
    /// The one field read here. A generic JSON value of the whole file held
    /// the state a second time, at several times its size.
    #[derive(Deserialize)]
    struct Probe {
        schema_version: Option<serde_json::Value>,
    }
    let probe: Probe = serde_json::from_str(data).ok()?;
    let Some(raw) = probe.schema_version else {
        return Some("no schema_version, V1 file".to_string());
    };
    let version = raw.as_u64()?;
    if version < u64::from(MIN_SUPPORTED_STATE_SNAPSHOT_SCHEMA_VERSION)
        || version > u64::from(CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION)
    {
        return Some(format!(
            "schema_version {version} is outside the supported window"
        ));
    }
    None
}

/// The height of `snapshot_<height>.json` and of the names
/// `quarantine_snapshots_above_height` gives it (`.json.reorg`, `.json.reorg.2`).
fn removable_snapshot_height(path: &std::path::Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let (height, rest) = name.strip_prefix("snapshot_")?.split_once(".json")?;
    if !rest.is_empty() && !rest.starts_with(".reorg") {
        return None;
    }
    height.parse().ok()
}

fn get_snapshot_height(path: &std::path::Path) -> Option<u64> {
    let stem = path.file_stem()?.to_str()?;
    let height_str = stem.strip_prefix("snapshot_")?;
    height_str.parse::<u64>().ok()
}

/// Oldest `StateSnapshotV2` schema that this binary will accept during the
/// Staged `ConsensusStateV2` migration window. Older snapshots must be restored
/// With an intermediate release first; silently accepting them would risk
/// Losing registry/tokenomics metadata that was not present yet.
pub const MIN_SUPPORTED_STATE_SNAPSHOT_SCHEMA_VERSION: u32 = 2;

/// Current durable snapshot schema emitted by this binary. This is the
/// `ConsensusStateV2` migration target.
///
/// Schema 5 adds the identity registry root field. Unlike the `poa_onboarding`
/// entry, which shipped at schema 4 without a bump (absent -> empty default ->
/// still true), identity enters the digest itself: a binary that did not know
/// the field must not validate a snapshot whose revocation set it silently
/// dropped, so the version gate is what makes the old code refuse cleanly.
///
/// Schema 6 adds the vault's folder registry on the same argument: folder
/// memberships are digestive state - a node that dropped them would hand the
/// screen a folder list that is not the chain's - so the field enters the
/// digest under a `>= 6` gate and pre-vault pinned digests stay byte-exact.
///
/// Schema 7 digests the `PoA` admission records and the compliance ledger
/// Both decide writes: a node that dropped an
/// admission set or a freeze would serve a chain that is not the chain's,
/// and the field shipped outside the digest was exactly the forgery surface
/// the note-registry lesson closed. Pre-schema-7 pinned digests stay
/// byte-exact: at 6 and below the two fields cannot affect the digest.
///
/// Schema 10 carries and digests the settlement registries (testnet
/// State that moved from `Blockchain` into the account
/// state when its writes became transaction doors. A node that dropped a
/// registration would serve a chain that is not the chain's; at 9 and below
/// the field cannot affect the digest.
///
/// Schema 11 carries and digests the scheme and suite statuses of the chain.
/// A status decides whether a signature family still
/// verifies, so a node that dropped a `Disabled` mark would accept signatures
/// the chain refuses; at 10 and below the field cannot affect the digest.
///
/// Schema 13 carries and digests the validator directory: the class,
/// operator key, quota and mobile bond of every registered validator. It is
/// folded into the state root, so a restore that dropped it would restore a
/// root that no peer computes. At 12 and below the field cannot affect the
/// digest and a snapshot without it restores an empty directory.
///
/// Schema 14 digests the B.U.D. registry. The field existed in schema 13
/// without digest binding; nonempty legacy copies must be refused, not migrated
/// by resealing unauthenticated storage and custody records.
///
/// Schema 12 carries and digests the reward-pool flag (testnet item 8). It
/// decides whether the epoch transition pays from the pre-funded pool, which
/// moves balances: a node that dropped the flag would either pay rewards the
/// chain does not pay or withhold rewards it does, and either way fork on the
/// next epoch boundary. At 11 and below the field cannot affect the digest,
/// and a snapshot without it restores the network profile's answer - what the
/// chain did before the flag existed.
///
/// Schema 15 adds the per-application claim freshness watermarks. Their
/// zero/`None` defaults are omitted from bincode commitments, so an older
/// snapshot remains byte-exact and migrates without rewriting its state root.
/// Once a claim writes either watermark, the snapshot must identify itself as
/// schema 15: an older binary must skip it as future state rather than ignore
/// the fields and restore replayable ownership claims.
///
/// Schema 16 carries and digests the quantum-account registry. The registry
/// is folded into the state root only while nonempty, so an empty registry
/// keeps this snapshot byte-exact even under the new version; a node that
/// dropped a registered account would compute a different root, which is why
/// the field enters the digest under the `>= 16` gate rather than being left
/// for serde defaults to silently restore as empty.
///
/// Schema 19 carries and digests what the state root folds and the snapshot
/// left out: the Universal Execution Layer state (contract code and storage,
/// aliases, assets, the UEL base fee, the foreign lane), the sub-atom balance
/// of every account and the authorization program of every program account.
/// A restore dropped all three, so on a chain that had used any of them, or
/// whose genesis sets a storage deposit rate, the restored root never matched
/// the block: start-up and state sync refused every snapshot the node had
/// written, after pruning had deleted the blocks it was meant to replace. The
/// same version digests every field of every validator; the older digest left
/// out the vote counters, the restaked weight, the HCLE registration and the
/// roles. At 18 and below none of this can affect the digest.
pub const CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION: u32 = 19;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshotV2MigrationReport {
    pub original_schema_version: u32,
    pub target_schema_version: u32,
    pub migrated: bool,
    pub requires_backup: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSnapshotV2 {
    pub schema_version: u32,
    pub height: u64,
    pub block_hash: String,
    pub genesis_hash: String,
    pub chain_id: u64,
    pub created_at: u128,
    pub balances: HashMap<Address, u64>,
    pub nonces: HashMap<Address, u64>,
    pub finalized_height: u64,
    pub finalized_hash: String,
    pub validators: HashMap<Address, crate::core::account::Validator>,
    pub unbonding_queue: Vec<crate::core::account::UnbondingEntry>,
    pub finality_certificates: Vec<FinalityCert>,

    // ConsensusStateV2 fields:
    pub epoch_index: u64,
    pub last_epoch_time: u64,
    pub base_fee: u64,
    pub block_reward: u64,
    pub bridge_root: [u8; 32],
    pub message_root: [u8; 32],
    pub settlement_root: [u8; 32],
    pub global_header_summary: [u8; 32],

    // --- schema_version 3: previously-unpersisted state. All
    // `#[serde(default)]` so schema-2 snapshots still deserialize (the fields
    // Simply come back empty/None - meaning "this feature wasn't active when the
    // Snapshot was taken", not data loss).
    //
    // GHOST-HUNTING NOTE: `registry`, `liveness`, and `invalid_votes`
    // Are NO LONGER persisted on `StateSnapshotV2` because the corresponding
    // Fields were removed from `AccountState` (the permissionless-registry
    // Feature is being unwound). They are intentionally NOT round-tripped:
    // Any caller that needs the live registry state must rebuild it from the
    // Chain via `submit_slashing_evidence` / `submit_registry_slashing_report`
    // (those paths now return a "removed" error, see `blockchain.rs`). The
    // `#[serde(default)]` on the (now removed) fields is gone, so V2
    // Snapshots written by older builds still deserialize cleanly (the missing
    // Fields are filled with `Default`).
    /// $BUD tokenomics parameters. NOTE: this is the source of truth for
    /// `block_reward` in the current build; the top-level `block_reward`
    /// Field is kept for wire compatibility but is written from
    /// `account_state.tokenomics.block_reward`.
    #[serde(default)]
    pub tokenomics: crate::tokenomics::TokenomicsParams,
    /// Tokenomics restore block (MUST restore together - see below). The timed
    /// Reserve burn counter, the reserve account and team vesting are one atomic
    /// Unit: restoring the burn counter without the reserve address (or vice
    /// Versa) would risk double-burning already-burned reserve. Kept as a single
    /// Optional struct so they can never be split.
    #[serde(default)]
    pub tokenomics_burn: Option<TokenomicsBurnSnapshot>,

    // ---: permissionless-registry persistence ---
    //
    // The ghost-hunting pass removed the `registry` / `liveness` /
    // `invalid_votes` fields from `AccountState` and (briefly) from this
    // Snapshot. The redesign reinstates them on `AccountState` and
    // Also round-trips them through the V2 snapshot so that liveness
    // Counters and registry membership survive a restart. `#[serde(default)]`
    // Keeps pre- V2 snapshots compatible: their `None` values get
    // Materialized as the empty registry/tracker on load.
    #[serde(default)]
    pub registry: Option<crate::registry::PermissionlessRegistry>,
    #[serde(default)]
    pub liveness: Option<crate::registry::LivenessTracker>,
    #[serde(default)]
    pub invalid_votes: Option<crate::registry::InvalidVoteTracker>,

    // --- BNS/NFT/app registry/Marketplace persistence
    // BNS registry was previously NOT round-tripped, so names were lost on restart from snapshot.
    // Now persisted with #[serde(default)] for backwards compatibility (old snapshots -> empty).
    #[serde(default)]
    pub bns_registry: Option<crate::bns::BnsRegistry>,
    #[serde(default)]
    pub nft_registry: Option<crate::socialfi::NftRegistry>,
    #[serde(default)]
    pub marketplace: Option<crate::data_market::MarketplaceRegistry>,
    #[serde(default, rename = "hub")]
    pub budlumxyz: Option<crate::budlumxyz::BudlumxyzRegistry>,
    #[serde(default)]
    pub governance: Option<crate::core::governance::GovernanceState>,
    #[serde(default)]
    pub ai_registry: Option<crate::ai::registry::AiRegistry>,
    #[serde(default)]
    pub note_registry: Option<crate::privacy::L1NoteRegistry>,
    #[serde(default)]
    pub bridge_state: Option<crate::cross_domain::BridgeState>,
    /// `PoA` admission records: admins, approvals and the KYC horizons.
    ///
    /// `#[serde(default)]` so older snapshots load; a chain with no
    /// permissioned domains restores an empty registry, which is the correct
    /// answer for it. The derived admitted sets are not stored - they are
    /// recomputed from these records at the next block close, so a snapshot
    /// can never carry an admitted set that disagrees with the records it
    /// was derived from.
    #[serde(default)]
    pub poa_onboarding: Option<crate::registry::poa_onboarding::PoAOnboarding>,
    /// The `PoA` compliance ledger (screening, freeze,
    /// travel-rule) alongside the admission records, both digested from
    /// schema 7.
    #[serde(default)]
    pub poa_compliance: Option<crate::registry::PoaComplianceRegistry>,
    /// Lifetime burned total, digested from schema 9.
    #[serde(default)]
    pub burned_total: u64,
    #[serde(default)]
    pub message_registry: Option<crate::cross_domain::message_registry::CrossDomainMessageRegistry>,
    #[serde(default)]
    pub external_roots:
        Option<BTreeMap<crate::domain::types::DomainId, crate::domain::types::Hash32>>,
    /// Escrowed external-domain prover bonds. `None` on a
    /// snapshot taken before the bond money existed, which is what such a
    /// chain had: declared numbers, no escrow.
    #[serde(default)]
    pub external_bond_escrow: Option<BTreeMap<Address, u64>>,
    /// The settlement registries (schema-10 bump). `None` on a snapshot
    /// taken before they were consensus state, which is what such a chain
    /// had in its state: nothing.
    #[serde(default)]
    pub settlement: Option<crate::settlement::SettlementRegistries>,
    /// The scheme and suite statuses (schema-11 bump). `None` reads as the
    /// genesis statuses, which is what a chain that never moved one had.
    #[serde(default)]
    pub scheme_registry: Option<SchemeRegistrySnapshot>,
    /// The reward-pool flag (schema-12 bump). `None` reads as the network
    /// profile's answer, which is what a chain that predates the flag did.
    #[serde(default)]
    pub reward_pool_enabled: Option<bool>,
    /// The validator directory (schema-13 bump). `None` reads as empty, which
    /// is what a chain that predates the validator door had.
    #[serde(default)]
    pub validator_directory: Option<crate::validators::ValidatorDirectory>,
    /// The B.U.D. registry. `None` reads as empty, which is what a chain
    /// that predates the B.U.D. door had.
    #[serde(default)]
    pub bud: Option<crate::bud::registry::BudRegistry>,
    /// Proof tasks and unpaid receipts.
    ///
    /// `#[serde(default)]` like its neighbours: a snapshot taken before this
    /// field existed comes back as an empty market, which is what such a
    /// chain had. Round-tripped rather than rebuilt, because an assigned task
    /// names the prover that took it and the epoch it was taken in, and a
    /// restart that forgot both would silently release every prover from work
    /// it had already committed to.
    #[serde(default)]
    pub proof_market: Option<crate::settlement::ProofMarketState>,

    /// The `did:bud` identity registry (schema-5 bump): DID records,
    /// credential commitments, revocations.
    ///
    /// `#[serde(default)]` so pre-identity snapshots load; the field is
    /// additionally OUTSIDE the schema-4 digest (the `>= 5` gate in
    /// `calculate_digest`), so snapshots written by older releases keep
    /// verifying against the pinned digests that existed before identity.
    #[serde(default)]
    pub identity: Option<crate::registry::IdentityRegistry>,

    /// The social-fi folder registry (schema-6 bump): which minted tokens
    /// are folders, and what each holds.
    ///
    /// `#[serde(default)]` so pre-vault snapshots load; the field is
    /// additionally outside the schema-5 digest (the `>= 6` gate in
    /// `calculate_digest`), so snapshots written before folders keep
    /// verifying against their pinned digests.
    #[serde(default)]
    pub vault: Option<crate::socialfi::VaultRegistry>,
    /// The quantum-account registry (schema-16 bump). `#[serde(default)]` so
    /// pre-registry snapshots load; the field enters the digest under the
    /// `>= 16` gate, so a pre-16 pinned digest stays byte-exact.
    #[serde(default)]
    pub quantum_accounts: Option<crate::account_abstraction::registry::QuantumAccountRegistry>,
    /// The shared-pool deposit escrow (schema-17 bump): the money locked
    /// behind occupancy rows of the `tokenomics::pool_deposit` table.
    /// `#[serde(default)]` so pre-deposit snapshots load; the field enters
    /// the digest under the `>= 17` gate, so a pre-17 pinned digest stays
    /// byte-exact.
    #[serde(default)]
    pub pool_deposit_escrow: Option<BTreeMap<Address, u64>>,
    /// Row-level deposit records (schema-17 group, same gate as the
    /// aggregate escrow above).
    #[serde(default)]
    pub pool_deposit_rows: Option<BTreeMap<String, (Address, u64)>>,
    /// Account policies (schema-18 bump). `#[serde(default)]` so pre-policy
    /// snapshots load; the field enters the digest under the `>= 18` gate,
    /// so a pre-18 pinned digest stays byte-exact.
    #[serde(default)]
    pub auth_policies: Option<crate::account_abstraction::auth_policy::AuthPolicyRegistry>,
    /// The Universal Execution Layer state (schema-19 bump): every contract
    /// namespace, the deploy freezes, the UEL base fee, the foreign lane, the
    /// staged migrations and the storage deposit rate. `#[serde(default)]` so
    /// older snapshots load; the field enters the digest under the `>= 19`
    /// gate, so a pre-19 pinned digest stays byte-exact.
    #[serde(default)]
    pub execution_state: Option<crate::execution::coordinator::state::ExecutionState>,
    /// The sub-atom balance of every account that has one (schema-19 group,
    /// same gate). Part of the account leaf, so a restore without it computes
    /// another accounts root.
    #[serde(default)]
    pub account_frac_attos: Option<BTreeMap<Address, u64>>,
    /// The authorization program of every program account (schema-19 group,
    /// same gate). A restore that dropped it would hand the account back to
    /// whoever holds a key for its address.
    #[serde(default)]
    pub account_auth_programs: Option<BTreeMap<Address, [u8; 32]>>,

    // --- C4 (P2): manifest signature (schema-4 wire). ---
    // RFC_GAP1 section 7: Ed25519 single signature + trust list + AllowUnsigned transition.
    // `#[serde(default)]` -> legacy schema-3 snapshots (no field) load as None.
    /// Ed25519 public key of the party signing the snapshot (from the trust list). None =
    /// `AllowUnsigned` (devnet / legacy-import transition window).
    #[serde(default)]
    pub manifest_signer: Option<[u8; 32]>,
    /// `sign(calculate_digest)` Ed25519 signature (64 bytes). None = `AllowUnsigned`.
    #[serde(default)]
    pub manifest_signature: Option<Vec<u8>>,
    /// Trust policy: `AllowUnsigned` (devnet/transition) | `RequireSigned` (production).
    /// Default `AllowUnsigned` -> backward compatible (legacy snapshots load).
    #[serde(default)]
    pub trust_policy: SnapshotTrustPolicy,

    pub snapshot_hash: String,
}

/// C4 trust policy (`RFC_GAP1` section 7.1: C-hybrid Task-1 trust model).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SnapshotTrustPolicy {
    /// Signature optional: OK if the digest matches (devnet / legacy-import window).
    /// Compile warning in a mainnet build (`RequireSigned` in production).
    #[default]
    AllowUnsigned,
    /// Signature REQUIRED: `manifest_signer` in the trust list + Ed25519 verify must pass.
    /// Unsigned/corrupt snapshot -> `verify_authentic` Err -> loader quarantine.
    RequireSigned,
}

/// The scheme registry as a snapshot stores it: `(identifier, status byte)`
/// pairs in ascending identifier order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// WIRING: chain surface - the block/snapshot paths that read it land with their wiring.
pub struct SchemeRegistrySnapshot {
    pub schemes: Vec<(u16, u8)>,
}

impl SchemeRegistrySnapshot {
    /// The snapshot form of a registry.
    #[must_use]
    pub fn of(registry: &crate::crypto::scheme::SchemeStatusRegistry) -> Self {
        Self {
            schemes: registry.entries(),
        }
    }

    /// The registry these entries describe.
    ///
    /// # Errors
    ///
    /// A message when the entries are not exactly the scheme table.
    pub fn restore(&self) -> Result<crate::crypto::scheme::SchemeStatusRegistry, String> {
        crate::crypto::scheme::SchemeStatusRegistry::from_entries(&self.schemes)
    }
}

/// C4 manifest authenticity error (loader quarantine class).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotAuthError {
    DigestMismatch,
    /// The scheme registry entries do not restore to a registry (an unknown
    /// row or status byte): refused, never repaired to genesis.
    SchemeRegistryInvalid,
    MissingSigner,
    MissingSignature,
    SignerNotTrusted,
    /// `RequireSigned` but the caller named nobody to trust.
    NoTrustList,
    InvalidSignerKey,
    InvalidSignatureLength,
    SignatureInvalid,
}

impl std::fmt::Display for SnapshotAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DigestMismatch => write!(f, "snapshot digest mismatch"),
            Self::SchemeRegistryInvalid => {
                write!(
                    f,
                    "snapshot scheme registry entries are not a valid registry"
                )
            }
            Self::MissingSigner => write!(f, "RequireSigned: manifest_signer missing"),
            Self::MissingSignature => {
                write!(f, "RequireSigned: manifest_signature missing")
            }
            Self::SignerNotTrusted => write!(f, "manifest signer not in trust list"),
            Self::NoTrustList => {
                write!(
                    f,
                    "RequireSigned: no trust list was supplied to check the signer against"
                )
            }
            Self::InvalidSignerKey => write!(f, "invalid signer pubkey"),
            Self::InvalidSignatureLength => write!(f, "invalid signature length"),
            Self::SignatureInvalid => write!(f, "signature verification failed"),
        }
    }
}

impl std::error::Error for SnapshotAuthError {}

/// Atomic tokenomics-burn restore block. These three
/// Values are ALWAYS captured and restored together to avoid double-burning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenomicsBurnSnapshot {
    pub timed_burn: crate::tokenomics::TimedBurnState,
    pub burn_reserve_address: Option<Address>,
    pub team_vesting: Option<(Address, crate::tokenomics::VestingSchedule)>,
}

pub struct StateSnapshotV2Params {
    pub height: u64,
    pub block_hash: String,
    pub genesis_hash: String,
    pub chain_id: u64,
    pub finalized_height: u64,
    pub finalized_hash: String,
    pub finality_certificates: Vec<FinalityCert>,
}

/// C3 helper: bincode any `Serialize` type into the hasher.
/// Deterministic - the struct field order is fixed and bincode is canonical.
fn hash_serializable<H: sha3::Digest, T: serde::Serialize>(hasher: &mut H, val: &T) {
    // A serialize failure used to fold into empty bytes, which makes two
    // different states hash the same - the state root is what nodes compare,
    // so a silent collision here is a fork with no error anywhere.
    let bytes = bincode::serialize(val).unwrap_or_else(|_| SNAPSHOT_SERIALIZE_FAILED.to_vec());
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);
}

/// C3 helper: `Option<T>` → tag (0=None / 1=Some) + serialize.
/// None and Some(default) hash differently (the forgery surface is closed).
fn hash_opt_serializable<H: sha3::Digest, T: serde::Serialize>(hasher: &mut H, opt: &Option<T>) {
    match opt {
        None => hasher.update([0u8]),
        Some(val) => {
            hasher.update([1u8]);
            hash_serializable(hasher, val);
        }
    }
}

impl StateSnapshotV2 {
    pub fn from_state(account_state: &AccountState, params: StateSnapshotV2Params) -> Self {
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let balances = account_state.get_all_balances();
        let nonces = account_state.get_all_nonces();
        let validators = account_state.validators.clone().into_iter().collect();
        let unbonding_queue = account_state.unbonding_queue.clone();

        // Capture the tokenomics burn block atomically.
        let tokenomics_burn = Some(TokenomicsBurnSnapshot {
            timed_burn: account_state.timed_burn.clone(),
            burn_reserve_address: account_state.burn_reserve_address,
            team_vesting: account_state.team_vesting,
        });

        let mut snapshot = Self {
            schema_version: CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION,
            height: params.height,
            block_hash: params.block_hash,
            genesis_hash: params.genesis_hash,
            chain_id: params.chain_id,
            created_at,
            balances,
            nonces,
            finalized_height: params.finalized_height,
            finalized_hash: params.finalized_hash,
            validators,
            unbonding_queue,
            finality_certificates: params.finality_certificates,
            epoch_index: account_state.epoch_index,
            last_epoch_time: account_state.last_epoch_time,
            base_fee: account_state.base_fee,
            // `block_reward` is read from the tokenomics module (the top-level
            // `state.block_reward` field no longer exists; see
            // `genesis.rs::build_state` and tokenomics refactor).
            // We mirror the value here for wire-compat with older consumers
            // That still expect a top-level `block_reward` field.
            block_reward: account_state.tokenomics.block_reward,
            bridge_root: account_state.bridge_root,
            message_root: account_state.message_root,
            settlement_root: account_state.settlement_root,
            global_header_summary: account_state.global_header_summary,
            bns_registry: Some(account_state.bns_registry.clone()),
            nft_registry: Some(account_state.nft_registry.clone()),
            marketplace: Some(account_state.marketplace.clone()),
            budlumxyz: Some(account_state.budlumxyz.clone()),
            governance: Some(account_state.governance.clone()),
            ai_registry: Some(account_state.ai_registry.clone()),
            note_registry: Some(account_state.note_registry.clone()),
            bridge_state: Some(account_state.bridge_state.clone()),
            poa_onboarding: Some(account_state.poa_onboarding.clone()),
            poa_compliance: Some(account_state.poa_compliance.clone()),
            burned_total: account_state.burned_total,
            message_registry: Some(account_state.message_registry.clone()),
            external_roots: Some(account_state.external_roots.clone()),
            external_bond_escrow: Some(account_state.external_bond_escrow.clone()),
            settlement: Some(account_state.settlement.clone()),
            scheme_registry: Some(SchemeRegistrySnapshot::of(&account_state.scheme_registry)),
            reward_pool_enabled: Some(account_state.reward_pool_enabled),
            validator_directory: Some(account_state.validator_directory.clone()),
            bud: Some(account_state.bud.clone()),
            proof_market: Some(account_state.proof_market.clone()),
            identity: Some(account_state.identity.clone()),
            vault: Some(account_state.vault.clone()),
            quantum_accounts: Some(account_state.quantum_accounts.clone()),
            pool_deposit_escrow: Some(account_state.pool_deposit_escrow.clone()),
            pool_deposit_rows: Some(account_state.pool_deposit_rows.clone()),
            auth_policies: Some(account_state.auth_policies.clone()),
            execution_state: Some(account_state.execution_state.clone()),
            account_frac_attos: Some(
                account_state
                    .accounts
                    .iter()
                    .filter(|(_, account)| account.frac_attos != 0)
                    .map(|(address, account)| (*address, account.frac_attos))
                    .collect(),
            ),
            account_auth_programs: Some(
                account_state
                    .accounts
                    .iter()
                    .filter_map(|(address, account)| {
                        account.auth_program_hash.map(|program| (*address, program))
                    })
                    .collect(),
            ),
            // `Registry`, `liveness`, and `invalid_votes` are no longer
            // Fields on `AccountState` (ghost-hunted). The struct fields were
            // Already removed above; the live state is recovered by routing
            // Any registry-touching calls through their "removed" mocks in
            // `blockchain.rs` / `chain_actor.rs`.
            tokenomics: account_state.tokenomics,
            tokenomics_burn,
            // Round-trip the permissionless registry + liveness +
            // Invalid-vote tracker so that liveness counters and registered
            // Members survive a snapshot/restore cycle.
            registry: Some(account_state.registry.clone()),
            liveness: Some(account_state.liveness.clone()),
            invalid_votes: Some(account_state.invalid_votes.clone()),
            // C4: default AllowUnsigned (devnet). Production loader signer
            // injects it and sets trust_policy=RequireSigned.
            manifest_signer: None,
            manifest_signature: None,
            trust_policy: SnapshotTrustPolicy::AllowUnsigned,
            snapshot_hash: String::new(),
        };
        snapshot.snapshot_hash = snapshot.calculate_hash();
        snapshot
    }

    /// (P2 schema-4) raw digest. Branches on `schema_version`:
    /// - `< 4`: legacy digest (backward compatible - verifies old on-disk snapshots).
    /// - `>= 4`: extended digest (`budlum.snapshot.v4` prefix + 15
    ///   previously unhashed fields). Closes the forgery surface (`RFC_GAP1`, "remaining gaps").
    pub fn calculate_digest(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        // Schema-4 domain-separation prefix (RFC_ACCESSGRANT_V2; the
        // lesson of f40f5f6: a one-sided root change is FORBIDDEN - bump it
        // together with the prefix).
        if self.schema_version >= 4 {
            hasher.update(b"budlum.snapshot.v4");
        }
        hasher.update(self.schema_version.to_le_bytes());
        hasher.update(self.height.to_le_bytes());
        // Two `String`s back to back. Both hold hex digests today, so both
        // are 64 characters in practice, but neither is a fixed-width type and
        // nothing on the restore path enforces a length: a snapshot arriving
        // from a peer can carry any pair whose concatenation matches. Prefix
        // the lengths rather than rely on a convention the type does not
        // encode.
        let block_hash = self.block_hash.as_bytes();
        hasher.update((block_hash.len() as u64).to_le_bytes());
        hasher.update(block_hash);
        let genesis_hash = self.genesis_hash.as_bytes();
        hasher.update((genesis_hash.len() as u64).to_le_bytes());
        hasher.update(genesis_hash);
        hasher.update(self.chain_id.to_le_bytes());

        // Schema 8 and above: every variable-length run carries its entry
        // count. Balances and nonces share one entry width, so without the
        // count an entry moved across the boundary kept the digest.
        let counted = self.schema_version >= 8;
        if counted {
            hasher.update((self.balances.len() as u64).to_le_bytes());
        }
        let mut balance_keys: Vec<_> = self.balances.keys().collect();
        balance_keys.sort();
        for key in balance_keys {
            hasher.update(key.0);
            hasher.update(self.balances[key].to_le_bytes());
        }

        if counted {
            hasher.update((self.nonces.len() as u64).to_le_bytes());
        }
        let mut nonce_keys: Vec<_> = self.nonces.keys().collect();
        nonce_keys.sort();
        for key in nonce_keys {
            hasher.update(key.0);
            hasher.update(self.nonces[key].to_le_bytes());
        }

        let mut validator_keys: Vec<_> = self.validators.keys().collect();
        validator_keys.sort();
        for key in validator_keys {
            hasher.update(key.0);
            let v = &self.validators[key];
            hasher.update(v.stake.to_le_bytes());
            hasher.update([u8::from(v.active)]);
            hasher.update([u8::from(v.slashed)]);
            hasher.update([u8::from(v.jailed)]);
            hasher.update(v.jail_until.to_le_bytes());
            // Length-prefixed. This digest is what a syncing node checks a
            // downloaded snapshot against, and `Validator` crosses the wire
            // with all four key fields `#[serde(default)]`, so the re-split
            // was reachable from a peer. See
            // `crate::crypto::key_set_preimage`.
            crate::crypto::key_set_preimage::update_consensus_keys_sha3(
                &mut hasher,
                &v.bls_public_key,
                &v.pop_signature,
                &v.lane_key,
            );
        }

        if counted {
            hasher.update((self.unbonding_queue.len() as u64).to_le_bytes());
        }
        for entry in &self.unbonding_queue {
            hasher.update(entry.address.0);
            hasher.update(entry.amount.to_le_bytes());
            hasher.update(entry.release_epoch.to_le_bytes());
        }

        hasher.update(self.finalized_height.to_le_bytes());
        hasher.update(self.finalized_hash.as_bytes());

        hasher.update(self.epoch_index.to_le_bytes());
        hasher.update(self.last_epoch_time.to_le_bytes());
        hasher.update(self.base_fee.to_le_bytes());
        hasher.update(self.block_reward.to_le_bytes());
        hasher.update(self.bridge_root);
        hasher.update(self.message_root);
        hasher.update(self.settlement_root);
        hasher.update(self.global_header_summary);

        // --- C3: the 15 previously unhashed fields in schema-4 (closing the
        //     forgery surface). Legacy (schema<4) skips this block -> backward compatible. ---
        if self.schema_version >= 4 {
            hash_serializable(&mut hasher, &self.tokenomics);
            hash_opt_serializable(&mut hasher, &self.tokenomics_burn);
            hash_opt_serializable(&mut hasher, &self.registry);
            hash_opt_serializable(&mut hasher, &self.liveness);
            hash_opt_serializable(&mut hasher, &self.invalid_votes);
            hash_opt_serializable(&mut hasher, &self.bns_registry);
            hash_opt_serializable(&mut hasher, &self.nft_registry);
            hash_opt_serializable(&mut hasher, &self.marketplace);
            hash_opt_serializable(&mut hasher, &self.budlumxyz);
            hash_opt_serializable(&mut hasher, &self.governance);
            hash_opt_serializable(&mut hasher, &self.ai_registry);
            // The private-note registry, which holds `spent_nullifiers`.
            //
            // Every other registry on this struct was already hashed here and
            // this one was not, so it crossed the wire outside the digest: a
            // peer serving a snapshot could drop nullifiers from the set and
            // the snapshot still verified. A nullifier that is absent has not
            // been spent, so the notes it retires become spendable again,
            // which is double-spend of private value with no forged signature
            // anywhere.
            //
            // `AccountState::calculate_state_root` already hashes
            // `note_registry.state_root()`, so a restored node diverges from
            // consensus at the next block rather than accepting the theft
            // permanently. That makes this a fail-loud bug rather than a
            // silent one; it does not make it acceptable, because the node
            // has already served requests against the restored state by then.
            hash_opt_serializable(&mut hasher, &self.note_registry);
            // The policy that decides whether a signature is required at all.
            //
            // `verify_authentic` reads this field to choose between accepting
            // an unsigned snapshot and demanding a trusted signer. Outside
            // the digest, it was the one field an attacker most wanted to
            // edit: flip `RequireSigned` to `AllowUnsigned` on a snapshot
            // whose digest already matches, and `verify_authentic` returns
            // `Ok(())` at the first match arm without ever looking at
            // `manifest_signer` or `manifest_signature`. The signature
            // requirement could be removed by the party it was meant to
            // constrain.
            //
            // `manifest_signer`, `manifest_signature` and `snapshot_hash`
            // stay out, and must: the first two are the signature over this
            // digest and the third is the digest, so including any of them
            // is a definition that cannot be satisfied.
            hash_serializable(&mut hasher, &self.trust_policy);
            hash_opt_serializable(&mut hasher, &self.bridge_state);
            hash_opt_serializable(&mut hasher, &self.message_registry);
            hash_opt_serializable(&mut hasher, &self.external_roots);
            // The proof market carries assigned tasks, each naming a prover
            // and an epoch, and unpaid receipts, each naming an amount. A
            // field that crosses the wire outside the digest is a field a
            // peer can edit without invalidating the snapshot, which for this
            // one means reassigning work or rewriting what is owed.
            hash_opt_serializable(&mut hasher, &self.proof_market);
            // finality_certificates: Vec - length prefix + serialize each element.
            let fc_bytes = bincode::serialize(&self.finality_certificates)
                .unwrap_or_else(|_| SNAPSHOT_SERIALIZE_FAILED.to_vec());
            hasher.update((fc_bytes.len() as u64).to_le_bytes());
            hasher.update(&fc_bytes);
            hasher.update(self.created_at.to_le_bytes());
        }
        // --- The identity registry (schema-5 bump). The gate is the version
        //     bump itself: at schema 4 the field cannot affect the digest,
        //     which is what keeps every pre-identity pinned digest exact;
        //     at 5 and above a node that dropped the revocation set produces
        //     a different hash, not a quietly-valid snapshot. ---
        if self.schema_version >= 5 {
            hash_opt_serializable(&mut hasher, &self.identity);
        }
        // --- The vault folder registry (schema-6 bump). The bump is again
        //     the whole mechanism: at 5 the field cannot affect the digest
        //     (pinned pre-vault hashes stay reproducible byte for byte), at
        //     6 and above a node that dropped folder memberships produces a
        //     different hash rather than a quietly-valid snapshot. ---
        if self.schema_version >= 6 {
            hash_opt_serializable(&mut hasher, &self.vault);
        }
        // --- The quantum-account registry (schema-16 bump). At 15 and below
        //     the field cannot affect the digest, so every pre-registry pinned
        //     hash stays reproducible byte for byte; at 16 and above a node
        //     that dropped a registered account produces a different hash
        //     rather than a quietly-valid snapshot. ---
        if self.schema_version >= 16 {
            hash_opt_serializable(&mut hasher, &self.quantum_accounts);
        }
        // --- The shared-pool deposit escrow (schema-17 bump). Same gate
        //     logic: at 16 and below the field cannot affect the digest, so
        //     every pre-deposit pinned hash stays byte-exact; at 17 and
        //     above a node that dropped a locked deposit produces a
        //     different hash rather than a quietly-valid snapshot. ---
        if self.schema_version >= 17 {
            hash_opt_serializable(&mut hasher, &self.pool_deposit_escrow);
            hash_opt_serializable(&mut hasher, &self.pool_deposit_rows);
        }
        // --- Account policies (schema-18 bump), gated the same way. ---
        if self.schema_version >= 18 {
            hash_opt_serializable(&mut hasher, &self.auth_policies);
        }
        // --- The execution layer, the sub-atom balances and the program
        //     accounts (schema-19 bump), gated the same way. ---
        if self.schema_version >= 19 {
            hash_opt_serializable(&mut hasher, &self.execution_state);
            hash_opt_serializable(&mut hasher, &self.account_frac_attos);
            hash_opt_serializable(&mut hasher, &self.account_auth_programs);
            // Every field of every validator, counted. The validator loop
            // above names its fields one by one and stopped naming them when
            // `last_proposed_block`, the vote counters, `restaked_weight`,
            // `hcle` and `roles` were added, so a peer could edit those
            // without breaking the digest. Hashing the derived encoding
            // covers whatever field comes next as well.
            let validators: BTreeMap<&Address, &crate::core::account::Validator> =
                self.validators.iter().collect();
            hash_serializable(&mut hasher, &validators);
        }
        // --- The PoA admission + compliance pair (schema-7 bump, /.
        // Same gate logic as identity and vault: at 6 and
        //     below these fields cannot affect the digest, at 7 and above a
        //     node that dropped an admission set or a freeze produces a
        //     different hash instead of a quietly-valid snapshot. ---
        if self.schema_version >= 7 {
            hash_opt_serializable(&mut hasher, &self.poa_onboarding);
            hash_opt_serializable(&mut hasher, &self.poa_compliance);
        }
        // Schema 9: the lifetime burned total bounds mint headroom, so a node
        // that dropped it would mint into room that burns had closed; the
        // external bond escrow is gated identically so pre-schema-9 snapshots
        // preserve their stored digest.
        if self.schema_version >= 9 {
            hash_opt_serializable(&mut hasher, &self.external_bond_escrow);
            hasher.update(self.burned_total.to_le_bytes());
        }
        // Schema 10: the settlement registries, gated the same way so a
        // pre-schema-10 digest stays byte-exact.
        if self.schema_version >= 10 {
            hash_opt_serializable(&mut hasher, &self.settlement);
        }
        // Schema 11: the scheme and suite statuses, gated the same way.
        if self.schema_version >= 11 {
            hash_opt_serializable(&mut hasher, &self.scheme_registry);
        }
        // Schema 12: the reward-pool flag, gated the same way.
        if self.schema_version >= 12 {
            hash_opt_serializable(&mut hasher, &self.reward_pool_enabled);
        }
        // Schema 13: the validator directory, gated the same way.
        if self.schema_version >= 13 {
            hash_opt_serializable(&mut hasher, &self.validator_directory);
        }
        // Schema 14: bind all B.U.D. custody, grant, quota and object state.
        // Schema 13 carried this field but did not hash it; its nonempty copies
        // are rejected by `verify` rather than silently resealed on migration.
        if self.schema_version >= 14 {
            hash_opt_serializable(&mut hasher, &self.bud);
        }

        hasher.finalize().into()
    }

    /// Recompute `snapshot_hash` over the current field set.
    ///
    /// Exists for fixtures that mutate a hashed field by hand. `trust_policy`
    /// is inside the digest, so a test that flips it and then calls
    /// `verify_authentic` gets `DigestMismatch` and never reaches the check
    /// it meant to exercise. Production code has no reason to call this: the
    /// hash is written once at construction and again by `sign_manifest`,
    /// which is the only writer that moves a hashed field.
    pub fn reseal_after_manual_edit(&mut self) {
        self.snapshot_hash = self.calculate_hash();
    }

    fn calculate_hash(&self) -> String {
        hex::encode(self.calculate_digest())
    }

    fn bud_payload_is_bound(&self) -> bool {
        // Schema 13's B.U.D. field was not in its digest: even an honestly
        // sealed legacy snapshot cannot prove a nonempty registry's contents.
        // Compare the entire struct, not `is_empty`, which is an operational
        // predicate and does not cover every serialized index.
        if self.schema_version < 14 {
            return self
                .bud
                .as_ref()
                .is_none_or(|registry| registry == &crate::bud::registry::BudRegistry::default());
        }
        // New snapshots must carry the registry, even when empty. Otherwise a
        // missing field could be silently defaulted into an apparently valid
        // fresh state by a caller that recomputes an unsigned digest.
        self.bud.is_some()
    }

    /// Fields introduced by a schema must not be smuggled into an older
    /// version whose readers are allowed to ignore them. Older rows
    /// legitimately restore zero/`None`; any written watermark requires the
    /// schema-15 gate that makes older binaries skip the snapshot.
    ///
    /// The schema-19 group works both ways: an older version may not carry
    /// it, because nothing in its digest binds it, and schema 19 may not omit
    /// it, because an omitted contract state would restore as an empty one.
    fn fields_match_schema(&self) -> bool {
        if self.schema_version >= 19 {
            if self.execution_state.is_none()
                || self.account_frac_attos.is_none()
                || self.account_auth_programs.is_none()
            {
                return false;
            }
        } else {
            // Compare the whole value, not `is_empty`: that is an operational
            // predicate and calls an empty bucket empty.
            let unbound_execution = self.execution_state.as_ref().is_some_and(|state| {
                *state != crate::execution::coordinator::state::ExecutionState::default()
            });
            let unbound_accounts = self
                .account_frac_attos
                .as_ref()
                .is_some_and(|rows| !rows.is_empty())
                || self
                    .account_auth_programs
                    .as_ref()
                    .is_some_and(|rows| !rows.is_empty());
            if unbound_execution || unbound_accounts {
                return false;
            }
        }
        if self.schema_version < 15 {
            let carries_app_binding_watermark =
                self.settlement.as_ref().is_some_and(|settlement| {
                    settlement
                        .app_binding
                        .apps
                        .values()
                        .any(|app| app.claim_expiry != 0 || app.anchored_claim_cursor.is_some())
                });
            if carries_app_binding_watermark {
                return false;
            }
        }
        true
    }

    pub fn verify(&self) -> bool {
        self.bud_payload_is_bound()
            && self.fields_match_schema()
            && self.snapshot_hash == self.calculate_hash()
    }

    /// C4: manifest authenticity verification (`RFC_GAP1` section 7.1, Task-1).
    ///
    /// - `AllowUnsigned` -> OK if `verify` (digest) passes (missing signer/sig accepted).
    /// - `RequireSigned` -> `manifest_signer` set + a valid `manifest_signature`
    ///   Ed25519(`calculate_digest`, signer) + the signer must be in the trust list.
    ///
    /// `trust_list` = None accepts any signer, for tests and devnet; in production
    /// The loader supplies the trust list from config (genesis bundle + CLI override).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn verify_authentic(
        &self,
        trust_list: Option<&[[u8; 32]]>,
    ) -> Result<(), SnapshotAuthError> {
        if !self.verify() {
            return Err(SnapshotAuthError::DigestMismatch);
        }
        if let Some(registry) = &self.scheme_registry {
            registry
                .restore()
                .map_err(|_| SnapshotAuthError::SchemeRegistryInvalid)?;
        }
        match self.trust_policy {
            SnapshotTrustPolicy::AllowUnsigned => Ok(()),
            SnapshotTrustPolicy::RequireSigned => {
                let signer = self
                    .manifest_signer
                    .ok_or(SnapshotAuthError::MissingSigner)?;
                let sig = self
                    .manifest_signature
                    .as_ref()
                    .ok_or(SnapshotAuthError::MissingSignature)?;
                // A `RequireSigned` manifest with nobody named to trust is not
                // "signed by someone we trust", it is "signed by anyone": a
                // key generated a second ago clears it. Both production
                // callers pass a list (`Blockchain` at :310 and :4771), so
                // this is the shape of the API rather than a live hole - but
                // the honest answer to "is this signer trusted?" is not "yes"
                // when nobody said who to trust. The signer and signature
                // checks stay above this: an unsigned manifest is still
                // reported as missing, not as untrusted.
                let Some(list) = trust_list else {
                    return Err(SnapshotAuthError::NoTrustList);
                };
                if !list.iter().any(|pk| pk == &signer) {
                    return Err(SnapshotAuthError::SignerNotTrusted);
                }
                // Ed25519 verify (ed25519-dalek; crypto crate reuse).
                // `verify_strict` rejects weak (low-order) public keys, which
                // `verify()` would accept; a weak key forges signatures for
                // almost any message (hardening research #44).
                let vk = VerifyingKey::from_bytes(&signer)
                    .map_err(|_| SnapshotAuthError::InvalidSignerKey)?;
                let sig_arr: [u8; 64] = sig
                    .as_slice()
                    .try_into()
                    .map_err(|_| SnapshotAuthError::InvalidSignatureLength)?;
                let signature = Signature::from_bytes(&sig_arr);
                let digest = self.calculate_digest();
                vk.verify_strict(&digest, &signature)
                    .map_err(|_| SnapshotAuthError::SignatureInvalid)
            }
        }
    }

    /// Fallible serialization for the durable snapshot-production path:
    /// Surfaces a serialization error to the caller instead of silently writing
    /// An empty/corrupt snapshot. This is the exact failure class that hid the
    /// Registry tuple-key bug.
    ///
    /// Convenience: fallible variant of [`Self::to_bytes`] used by snapshot
    /// persistence and round-trip verification.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub(crate) fn try_to_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|e| format!("Failed to serialize snapshot V2: {e}"))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        // Fail-fast rather than silently produce empty bytes. StateSnapshotV2
        // Is a plain data type post- (no tuple-key maps), so failure is a bug.
        self.try_to_bytes()
            .unwrap_or_else(|_| SNAPSHOT_SERIALIZE_FAILED.to_vec())
    }

    /// Produce the staged migration report used by the offline
    /// `--migrate-v2` gate and by tests. deliberately keeps this
    /// As a *skeleton*: supported schema-2 snapshots deserialize through
    /// `#[serde(default)]` fields and are rewritten as schema 3 by
    /// `from_state`; unsupported versions fail closed instead of being guessed.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn migration_report(&self) -> Result<StateSnapshotV2MigrationReport, String> {
        if !self.bud_payload_is_bound() {
            return Err(String::from(
                "B.U.D. registry missing from schema 14 or nonempty without a schema 14 digest",
            ));
        }
        if self.schema_version < MIN_SUPPORTED_STATE_SNAPSHOT_SCHEMA_VERSION {
            return Err(format!(
                "Unsupported legacy snapshot schema_version {} (minimum supported is {}; staged migration hook rejected)",
                self.schema_version, MIN_SUPPORTED_STATE_SNAPSHOT_SCHEMA_VERSION
            ));
        }
        if self.schema_version > CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION {
            return Err(format!(
                "Unsupported future snapshot schema_version {} (current max supported is {}; staged migration hook rejected)",
                self.schema_version, CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
            ));
        }

        let mut notes = Vec::new();
        if self.schema_version < CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION {
            notes.push(
                format!(
                    "snapshot below current schema accepted through serde defaults; rewritten to schema-{CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION} with GAP-2/identity digest + AllowUnsigned (C6 legacy-import)"
                ),
            );
        } else {
            notes.push(format!(
                "snapshot already at current schema-{CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION}"
            ));
        }

        Ok(StateSnapshotV2MigrationReport {
            original_schema_version: self.schema_version,
            target_schema_version: CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION,
            migrated: self.schema_version < CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION,
            requires_backup: true,
            notes,
        })
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        // Same ceiling as the V1 entry point and the bounded disk reader:
        // no snapshot is parsed before its size is checked, whoever hands
        // it over.
        if data.len() as u64 > crate::core::bounded_read::MAX_SNAPSHOT_BYTES {
            return Err(format!(
                "snapshot V2 exceeds the {} byte ceiling",
                crate::core::bounded_read::MAX_SNAPSHOT_BYTES
            ));
        }
        let mut snapshot: Self = serde_json::from_slice(data)
            .map_err(|e| format!("Failed to parse snapshot V2: {e}"))?;
        snapshot.migration_report()?;
        if !snapshot.verify() {
            return Err(format!(
                "snapshot schema {} does not match its own digest",
                snapshot.schema_version
            ));
        }
        // C6 legacy import (RFC_GAP1 section 7.3, AllowUnsigned transition window):
        // Schema<4 snapshots arrived with the old digest; the new code recomputes
        // the schema-4 snapshot_hash + AllowUnsigned (devnet transition).
        // A RequireSigned production loader expects a signature (sign_manifest).
        if snapshot.schema_version < CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION {
            // Older schemas never authenticated a B.U.D. registry. `verify()`
            // above refuses nonempty copies; only a provably empty historical
            // registry may be materialized into the required schema-14 field.
            snapshot.bud.get_or_insert_with(Default::default);
            // The same rule for the schema-19 group: `verify()` refused any
            // older snapshot that carried it, so what is materialized here is
            // the empty value. Whether that is the truth of the chain is for
            // the state root check of the restore path to say.
            snapshot
                .execution_state
                .get_or_insert_with(Default::default);
            snapshot
                .account_frac_attos
                .get_or_insert_with(Default::default);
            snapshot
                .account_auth_programs
                .get_or_insert_with(Default::default);
            snapshot.schema_version = CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION;
            snapshot.snapshot_hash = snapshot.calculate_hash();
        }
        Ok(snapshot)
    }

    /// C4: sign the snapshot (production loader / HSM signer).
    ///
    /// Order matters here, and it is the reason this function is not three
    /// lines. `trust_policy` is inside the digest, so setting it after
    /// signing would sign one digest and leave the struct describing a
    /// different one: `verify_authentic` would then fail at `verify()` with
    /// `DigestMismatch` before it ever checked the signature it was handed.
    /// The policy is therefore committed first, the digest computed over the
    /// final field set, and `snapshot_hash` refreshed to match, so that the
    /// bytes that were signed and the bytes that will be verified are the
    /// same bytes.
    pub fn sign_manifest(
        &mut self,
        secret_key: &ed25519_dalek::SigningKey,
        signer_pubkey: [u8; 32],
    ) {
        use ed25519_dalek::Signer;
        self.trust_policy = SnapshotTrustPolicy::RequireSigned;
        let digest = self.calculate_digest();
        let signature = secret_key.sign(&digest).to_bytes();
        self.manifest_signer = Some(signer_pubkey);
        self.manifest_signature = Some(signature.to_vec());
        // `manifest_signer`, `manifest_signature` and `snapshot_hash` are all
        // outside the digest, so assigning them does not invalidate what was
        // just signed. `trust_policy` is inside it, which is why the stored
        // hash has to be recomputed after the policy moved.
        self.snapshot_hash = hex::encode(digest);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_snapshot_creation() {
        let account_state = AccountState::new();
        let snapshot = StateSnapshot::from_state(
            100,
            "blockhash123".to_string(),
            45262,
            &account_state,
            0,
            "genhash".to_string(),
        );
        assert_eq!(snapshot.height, 100);
        assert_eq!(snapshot.chain_id, 45262);
        assert!(!snapshot.snapshot_hash.is_empty());
    }
    #[test]
    fn test_snapshot_verify() {
        let account_state = AccountState::new();
        let snapshot = StateSnapshot::from_state(
            50,
            "hash".to_string(),
            42,
            &account_state,
            10,
            "finalhash".to_string(),
        );
        assert!(snapshot.verify());
    }
    #[test]
    fn legacy_digest_version_verifies_against_its_own_digest() {
        let account_state = AccountState::new();
        let mut snapshot =
            StateSnapshot::from_state(5, "h".to_string(), 42, &account_state, 1, "f".to_string());
        let counted_hash = snapshot.snapshot_hash.clone();
        snapshot.digest_version = 0;
        assert!(!snapshot.verify());
        snapshot.snapshot_hash = snapshot.calculate_hash();
        assert!(snapshot.verify());
        assert_ne!(snapshot.snapshot_hash, counted_hash);
        let mut value = serde_json::to_value(&snapshot).expect("to value");
        value
            .as_object_mut()
            .expect("object")
            .remove("digest_version");
        let legacy: StateSnapshot = serde_json::from_value(value).expect("parse legacy blob");
        assert_eq!(legacy.digest_version, 0);
        assert!(legacy.verify());
    }
    #[test]
    fn the_retention_is_kept_and_the_rest_is_released() {
        let manager = PruningManager::new(100, 1000, "./snapshots".to_string());
        assert_eq!(manager.released_through(50, 0), 0);
        assert_eq!(manager.released_through(100, 0), 0);
        assert_eq!(manager.released_through(200, 0), 100);
    }
    #[test]
    fn caller_can_only_increase_pruning_retention() {
        let manager = PruningManager::new(100, 1000, "./snapshots".to_string());
        let configured = manager.released_through(1_000, 0);
        assert_eq!(manager.released_through(1_000, 1), configured);
        assert_eq!(manager.released_through(1_000, 500), 500);
        assert_eq!(manager.released_through(1_000, u64::MAX), 0);
    }

    #[test]
    fn test_archive_mode_never_prunes() {
        let manager =
            PruningManager::new(100, 1000, "./snapshots".to_string()).with_archive_mode(true);

        // Whatever the heights look like, an archive node releases nothing.
        assert_eq!(manager.released_through(200, 0), 0);
        assert_eq!(manager.released_through(1_000_000, 100), 0);
    }

    #[test]
    fn test_archive_mode_defaults_to_false() {
        let manager = PruningManager::new(100, 1000, "./snapshots".to_string());
        assert!(!manager.archive_mode);
    }

    #[test]
    fn test_snapshot_interval() {
        let manager = PruningManager::new(100, 1000, "./snapshots".to_string());
        assert!(!manager.should_create_snapshot(0));
        assert!(!manager.should_create_snapshot(500));
        assert!(manager.should_create_snapshot(1000));
        assert!(manager.should_create_snapshot(2000));
    }

    #[test]
    fn reorg_quarantines_snapshots_above_fork_point() {
        use std::fs;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        fs::write(dir.path().join("snapshot_10.json"), "{}").unwrap();
        fs::write(dir.path().join("snapshot_20.json"), "{}").unwrap();
        fs::write(dir.path().join("snapshot_30.json"), "{}").unwrap();
        let manager = PruningManager::new(100, 1000, dir.path().to_string_lossy().to_string());

        assert_eq!(manager.quarantine_snapshots_above_height(20).unwrap(), 1);
        assert!(dir.path().join("snapshot_10.json").exists());
        assert!(dir.path().join("snapshot_20.json").exists());
        assert!(dir.path().join("snapshot_30.json.reorg").exists());
    }

    /// The V2 startup loader leaves V1 and foreign-version files alone.
    #[test]
    fn v2_loader_does_not_quarantine_v1_or_out_of_window_files() {
        use std::fs;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let v1 = dir.path().join("snapshot_10.json");
        let future = dir.path().join("snapshot_20.json");
        fs::write(&v1, r#"{"height":10}"#).unwrap();
        let future_blob = format!(
            r#"{{"schema_version":{}}}"#,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION + 1
        );
        fs::write(&future, future_blob).unwrap();
        let manager = PruningManager::new(100, 1000, dir.path().to_string_lossy().to_string());

        assert!(manager.load_latest_snapshot_v2(u64::MAX).unwrap().is_none());
        assert!(v1.exists(), "a V1 file must not be renamed");
        assert!(future.exists(), "a newer-release file must not be renamed");
    }

    /// A corrupt file is still quarantined.
    #[test]
    fn v2_loader_still_quarantines_a_file_that_does_not_parse() {
        use std::fs;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let bad = dir.path().join("snapshot_5.json");
        fs::write(&bad, "not json").unwrap();
        let manager = PruningManager::new(100, 1000, dir.path().to_string_lossy().to_string());

        assert!(manager.load_latest_snapshot_v2(u64::MAX).is_err());
        assert!(dir.path().join("snapshot_5.json.corrupted").exists());
    }

    /// A character cannot move from `block_hash` into `genesis_hash`.
    ///
    /// `calculate_digest` appended the two `String`s with nothing between
    /// them. Both hold hex digests in practice, but neither is a fixed-width
    /// type and no restore path enforces a length, so a snapshot arriving from
    /// a peer could carry any pair whose concatenation matched an honest one
    /// and reproduce the digest `verify()` checks.
    #[test]
    fn a_snapshot_cannot_shift_bytes_between_its_two_hash_fields() {
        let account_state = AccountState::new();
        let honest = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 7,
                block_hash: "aabb".to_string(),
                genesis_hash: "ccdd".to_string(),
                chain_id: 42,
                finalized_height: 0,
                finalized_hash: "ee".to_string(),
                finality_certificates: vec![],
            },
        );
        let shifted = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 7,
                // The same eight characters, split one place to the left.
                block_hash: "aab".to_string(),
                genesis_hash: "bccdd".to_string(),
                chain_id: 42,
                finalized_height: 0,
                finalized_hash: "ee".to_string(),
                finality_certificates: vec![],
            },
        );

        let honest_concat = format!("{}{}", honest.block_hash, honest.genesis_hash);
        let shifted_concat = format!("{}{}", shifted.block_hash, shifted.genesis_hash);
        assert_eq!(
            honest_concat, shifted_concat,
            "the fixture must actually be a re-split, or this test proves \
             nothing about the boundary"
        );

        assert_ne!(
            honest.calculate_digest(),
            shifted.calculate_digest(),
            "two snapshots whose hash fields concatenate alike must not share \
             a digest; `verify()` is what a syncing node checks"
        );
    }

    #[test]
    fn test_snapshot_v2_creation_and_numerical_sorting() {
        let account_state = AccountState::new();
        let snapshot_v2 = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 105,
                block_hash: "block_hash_v2".to_string(),
                genesis_hash: "genesis_hash_v2".to_string(),
                chain_id: 42,
                finalized_height: 50,
                finalized_hash: "finalized_hash_v2".to_string(),
                finality_certificates: vec![],
            },
        );

        assert_eq!(
            snapshot_v2.schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        ); // Bumped 2->3
        assert_eq!(snapshot_v2.height, 105);
        assert!(snapshot_v2.verify());

        let bytes = snapshot_v2.to_bytes();
        let deserialized = StateSnapshotV2::from_bytes(&bytes).unwrap();
        assert_eq!(deserialized.height, 105);
        assert_eq!(
            deserialized.schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        ); // Bumped 2->3
        assert!(deserialized.verify());

        // Test numerical sorting helper
        let path1 = std::path::Path::new("snapshot_100.json");
        let path2 = std::path::Path::new("snapshot_9.json");
        assert_eq!(get_snapshot_height(path1).unwrap(), 100);
        assert_eq!(get_snapshot_height(path2).unwrap(), 9);
    }

    /// The C3 digest hashes optional sub-states with `hash_serializable`, which
    /// is `bincode::serialize` under the hood. A `skip_serializing_if` on a
    /// field of one of those types would drop the field from the preimage, and
    /// two states that differ only in that field would then digest equal. This
    /// test pins the property on the settlement registries: a registry that has
    /// recorded its first quantum-canary commit must not digest equal to one
    /// that has recorded none.
    #[test]
    fn a_written_optional_substate_changes_the_snapshot_digest() {
        let empty_state = AccountState::new();
        let mut written_state = AccountState::new();
        written_state
            .settlement
            .quantum
            .commit(
                9,
                Address::from_hex(&"0a".repeat(32)).expect("address"),
                [0x7Au8; 32],
            )
            .expect("first canary commit is accepted");
        assert!(!written_state.settlement.quantum.is_empty());

        let params = || StateSnapshotV2Params {
            height: 1,
            block_hash: "block".into(),
            genesis_hash: "genesis".into(),
            chain_id: 45_262,
            finalized_height: 0,
            finalized_hash: "genesis".into(),
            finality_certificates: vec![],
        };
        let empty = StateSnapshotV2::from_state(&empty_state, params());
        let written = StateSnapshotV2::from_state(&written_state, params());
        assert_ne!(
            empty.calculate_digest(),
            written.calculate_digest(),
            "a canary commit is settlement state and must reach the snapshot digest"
        );
    }

    #[test]
    fn app_binding_watermarks_require_snapshot_schema_fifteen() {
        let mut account_state = AccountState::new();
        let id = crate::settlement::app_binding::app_binding_id(7, b"legacy-app");
        account_state.settlement.app_binding.apps.insert(
            id,
            crate::settlement::app_binding::AppBindingApp {
                app_binding_id: id,
                owner: Address::zero(),
                domain_key: 7,
                origin_app: b"legacy-app".to_vec(),
                manifest_hash: [3u8; 32],
                mirror_account: crate::settlement::app_binding::mirror_account(id),
                status: crate::settlement::app_binding::AppBindingStatus::Active,
                registered_at_block: 1,
                claim_expiry: 0,
                anchored_claim_cursor: None,
            },
        );
        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 7,
                block_hash: "block".into(),
                genesis_hash: "genesis".into(),
                chain_id: 45_262,
                finalized_height: 0,
                finalized_hash: "genesis".into(),
                finality_certificates: vec![],
            },
        );
        snapshot.schema_version = 14;
        snapshot.reseal_after_manual_edit();
        assert!(
            snapshot.verify(),
            "default watermarks preserve a schema-14 snapshot commitment"
        );

        snapshot
            .settlement
            .as_mut()
            .unwrap()
            .app_binding
            .apps
            .get_mut(&id)
            .unwrap()
            .claim_expiry = 99;
        snapshot.reseal_after_manual_edit();
        assert!(
            !snapshot.verify(),
            "a written watermark must not hide behind schema 14"
        );
        snapshot.schema_version = 15;
        snapshot.reseal_after_manual_edit();
        assert!(snapshot.verify());

        let restored = StateSnapshotV2::from_bytes(&snapshot.to_bytes()).unwrap();
        assert_eq!(
            restored
                .settlement
                .as_ref()
                .unwrap()
                .app_binding
                .apps
                .get(&id)
                .unwrap()
                .claim_expiry,
            99
        );
        assert!(restored.verify());
    }

    #[test]
    fn test_snapshot_quarantine() {
        use std::fs;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let manager = PruningManager::new(100, 1000, dir.path().to_str().unwrap().to_string());

        // 1. Create a dummy corrupted snapshot file
        let path = dir.path().join("snapshot_50.json");
        fs::write(&path, "corrupted JSON data").unwrap();

        // 2. Try loading it
        let res = manager.load_latest_snapshot();
        assert!(res.is_err());

        // 3. Verify it was quarantined (renamed to snapshot_50.json.corrupted)
        let quarantined_path = dir.path().join("snapshot_50.json.corrupted");
        assert!(quarantined_path.exists());
        assert!(!path.exists());
    }

    /// Numerical order, not lexicographic, and only live snapshot files.
    #[test]
    fn snapshot_heights_lists_live_files_newest_first() {
        use std::fs;
        let dir = tempfile::tempdir().unwrap();
        let pm = PruningManager::new(10, 100, dir.path().to_string_lossy().to_string());
        assert!(pm.snapshot_heights().is_empty());
        for name in [
            "snapshot_9.json",
            "snapshot_100.json",
            "snapshot_500.json.corrupted",
            "snapshot_600.json.reorg",
            "notes.json",
        ] {
            fs::write(dir.path().join(name), "{}").unwrap();
        }
        assert_eq!(pm.snapshot_heights(), vec![100, 9]);
    }

    #[test]
    fn old_snapshots_leave_and_the_spare_ones_stay() {
        use std::fs;
        let dir = tempfile::tempdir().unwrap();
        let pm = PruningManager::new(10, 100, dir.path().to_string_lossy().to_string());
        for height in [100, 200, 300, 400, 500, 600] {
            fs::write(dir.path().join(format!("snapshot_{height}.json")), "{}").unwrap();
        }
        let aside = |name: &str| dir.path().join(name);
        for name in [
            "snapshot_150.json.reorg",
            "snapshot_150.json.reorg.2",
            "snapshot_350.json.reorg",
            "snapshot_100.json.corrupted",
        ] {
            fs::write(aside(name), "{}").unwrap();
        }
        // The one at 500 restores: it and two older ones stay, and so does
        // everything newer.
        assert_eq!(pm.oldest_kept_snapshot(500), Some(300));
        pm.remove_snapshots_below(300);
        assert_eq!(pm.snapshot_heights(), vec![600, 500, 400, 300]);
        assert!(!aside("snapshot_150.json.reorg").exists());
        assert!(!aside("snapshot_150.json.reorg.2").exists());
        assert!(aside("snapshot_350.json.reorg").exists());
        assert!(aside("snapshot_100.json.corrupted").exists());
        // Nothing more to remove, and nothing is.
        assert_eq!(pm.oldest_kept_snapshot(500), Some(300));
        assert_eq!(pm.oldest_kept_snapshot(299), None);
    }

    /// A commit looks for old snapshots only once some piled up, and not again
    /// right after they went.
    #[test]
    fn pruning_is_due_when_snapshots_piled_up() {
        use std::fs;
        let dir = tempfile::tempdir().unwrap();
        let pm = PruningManager::new(10, 100, dir.path().to_string_lossy().to_string());
        for height in 1..=8 {
            fs::write(dir.path().join(format!("snapshot_{height}.json")), "{}").unwrap();
        }
        assert!(!pm.prune_is_due());
        fs::write(dir.path().join("snapshot_9.json"), "{}").unwrap();
        assert!(pm.prune_is_due());
        pm.remove_snapshots_below(5);
        assert!(!pm.prune_is_due());
    }

    /// A file that carries another height than its name is damaged. The
    /// callers ask for the next older height after a refusal, so a height above
    /// the name sent them back to the same file for good.
    #[test]
    fn a_snapshot_under_another_height_is_quarantined() {
        use std::fs;
        let dir = tempfile::tempdir().unwrap();
        let pm = PruningManager::new(10, 100, dir.path().to_string_lossy().to_string());
        let snapshot = StateSnapshotV2::from_state(
            &AccountState::new(),
            StateSnapshotV2Params {
                height: 700,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: String::new(),
                finality_certificates: vec![],
            },
        );
        pm.save_snapshot_v2(&snapshot).unwrap();
        fs::rename(
            dir.path().join("snapshot_700.json"),
            dir.path().join("snapshot_50.json"),
        )
        .unwrap();
        assert!(pm.load_latest_snapshot_v2(600).is_err());
        assert!(dir.path().join("snapshot_50.json.corrupted").exists());
    }

    #[test]
    fn the_v2_loader_respects_the_height_bound() {
        let dir = tempfile::tempdir().unwrap();
        let pm = PruningManager::new(10, 100, dir.path().to_string_lossy().to_string());
        for height in [100, 200] {
            let snapshot = StateSnapshotV2::from_state(
                &AccountState::new(),
                StateSnapshotV2Params {
                    height,
                    block_hash: "h".into(),
                    genesis_hash: "g".into(),
                    chain_id: 1,
                    finalized_height: 0,
                    finalized_hash: String::new(),
                    finality_certificates: vec![],
                },
            );
            pm.save_snapshot_v2(&snapshot).unwrap();
        }
        let height_at = |bound| {
            pm.load_latest_snapshot_v2(bound)
                .unwrap()
                .map(|snapshot| snapshot.height)
        };
        assert_eq!(height_at(u64::MAX), Some(200));
        assert_eq!(height_at(199), Some(100));
        assert_eq!(height_at(99), None);
    }

    #[test]
    fn test_snapshot_v2_migration_hook_rejects_unsupported_versions() {
        let account_state = AccountState::new();
        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "".into(),
                finality_certificates: vec![],
            },
        );

        snapshot.schema_version = 1;
        let bytes_v1 = serde_json::to_vec(&snapshot).unwrap();
        assert!(StateSnapshotV2::from_bytes(&bytes_v1)
            .unwrap_err()
            .contains("minimum supported is 2"));

        snapshot.schema_version = 99;
        let bytes_v99 = serde_json::to_vec(&snapshot).unwrap();
        // Derived from the constant, not written as a literal: a hard-coded
        // "4" broke the moment the schema advanced to 6, and the error text
        // already interpolates the constant on the production side.
        let max_note = format!("current max supported is {CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION}");
        assert!(StateSnapshotV2::from_bytes(&bytes_v99)
            .unwrap_err()
            .contains(max_note.as_str()));

        snapshot.schema_version = 2;
        let report = snapshot.migration_report().unwrap();
        assert_eq!(report.original_schema_version, 2);
        assert_eq!(
            report.target_schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        );
        assert!(report.migrated);
        assert!(report.requires_backup);
        let note = format!(
            "snapshot below current schema accepted through serde defaults; rewritten to schema-{CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION}"
        );
        assert!(
            report.notes[0].starts_with(note.as_str()),
            "note drifted: {}",
            report.notes[0]
        );

        snapshot.schema_version = CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION;
        let bytes_current = serde_json::to_vec(&snapshot).unwrap();
        let current = StateSnapshotV2::from_bytes(&bytes_current).unwrap();
        let report = current.migration_report().unwrap();
        assert!(!report.migrated);
        assert!(report.notes[0].contains("already at current schema"));
    }

    /// The V2 snapshot is JSON. Every registry it carries keys at least one
    /// map by a 32-byte id or a tuple, and `serde_json` refuses such keys
    /// at the first non-empty entry, so on `main` this test failed with
    /// "key must be a string" as soon as the bridge held one transfer. The
    /// write path only logged that, which meant a chain with any bridge,
    /// AI or storage activity never produced a V2 snapshot again. The map
    /// key helper (`core::map_keys`) is what makes this pass; the bridge
    /// root and the replay store must survive the round trip unchanged.
    #[test]
    fn snapshot_v2_round_trips_with_a_populated_bridge() {
        use crate::cross_domain::AssetId;

        let mut account_state = AccountState::new();
        let asset = AssetId(crate::core::hash::hash_fields_bytes(&[b"asset"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        account_state.bridge_state.register_asset(asset, 1).unwrap();
        let (transfer, _event) = account_state
            .bridge_state
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 1000)
            .unwrap();
        let expected_root = account_state.bridge_state.root();

        let snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 11,
                block_hash: "hash11".into(),
                genesis_hash: "genesis".into(),
                chain_id: 1,
                finalized_height: 10,
                finalized_hash: "final10".into(),
                finality_certificates: vec![],
            },
        );

        let bytes = snapshot
            .try_to_bytes()
            .expect("a populated bridge must serialise to JSON");
        let json = String::from_utf8(bytes.clone()).unwrap();
        assert!(
            json.contains(&hex::encode(transfer.message_id)),
            "the transfer must be keyed by its hex message id in the JSON"
        );

        let restored = StateSnapshotV2::from_bytes(&bytes).unwrap();
        assert!(restored.verify());
        let mut bridge = restored.bridge_state.expect("bridge state must be present");
        assert_eq!(bridge.root(), expected_root);
        assert_eq!(
            bridge.transfer(&transfer.message_id).map(|t| t.amount),
            Some(crate::core::money::Bud::new(100))
        );
        // The tuple-keyed outbound nonce map came back too: the lock above
        // consumed nonce 0, so the next one on that route is 1.
        assert_eq!(bridge.replay.next_nonce(1, 2, owner), 1);
    }

    #[test]
    fn test_snapshot_v2_migration_roundtrip_with_tokenomics_burn() {
        let mut account_state = AccountState::new();
        account_state.tokenomics.block_reward = 12345;
        let snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 42,
                block_hash: "hash42".into(),
                genesis_hash: "genesis42".into(),
                chain_id: 1,
                finalized_height: 40,
                finalized_hash: "final40".into(),
                finality_certificates: vec![],
            },
        );

        let bytes = snapshot.to_bytes();
        let restored = StateSnapshotV2::from_bytes(&bytes).unwrap();
        assert_eq!(restored.height, 42);
        assert_eq!(restored.block_reward, 12345);
        assert!(restored.tokenomics_burn.is_some());
        assert!(restored.verify());
    }

    #[test]
    fn governance_snapshot_roundtrip_persists_proposals() {
        let mut account_state = AccountState::new();
        let proposer = Address::from([7u8; 32]);
        account_state
            .governance
            .create_proposal(
                proposer,
                crate::core::governance::ProposalType::ParameterUpdate(
                    "min_stake".into(),
                    "5000".into(),
                ),
                0,
                10,
            )
            .unwrap();

        let snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 7,
                block_hash: "hash7".into(),
                genesis_hash: "genesis7".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "".into(),
                finality_certificates: vec![],
            },
        );
        let bytes = snapshot.to_bytes();
        let restored = StateSnapshotV2::from_bytes(&bytes).unwrap();
        let rebuilt = AccountState::from_snapshot_v2(&restored);
        assert_eq!(rebuilt.governance.next_proposal_id, 1);
        assert_eq!(rebuilt.governance.proposals.len(), 1);
    }

    #[test]
    fn tokenomics_snapshot_roundtrip_preserves_full_params() {
        let mut account_state = AccountState::new();
        account_state.tokenomics.community = 123;
        account_state.tokenomics.tx_fee_burn_ratio_fixed = 456;
        account_state.tokenomics.annual_burn_ratio_fixed = 789;
        account_state.timed_burn.years_burned = 2;
        account_state.burn_reserve_address = Some(Address::from([3u8; 32]));
        account_state.team_vesting = Some((
            Address::from([4u8; 32]),
            crate::tokenomics::VestingSchedule {
                total: 5_000,
                start_epoch: 1,
                cliff_epochs: 2,
                duration_epochs: 3,
            },
        ));

        let snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 9,
                block_hash: "hash9".into(),
                genesis_hash: "genesis9".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "".into(),
                finality_certificates: vec![],
            },
        );
        let restored = StateSnapshotV2::from_bytes(&snapshot.to_bytes()).unwrap();
        let rebuilt = AccountState::from_snapshot_v2(&restored);
        assert_eq!(rebuilt.tokenomics.community, 123);
        assert_eq!(rebuilt.tokenomics.tx_fee_burn_ratio_fixed, 456);
        assert_eq!(rebuilt.tokenomics.annual_burn_ratio_fixed, 789);
        assert_eq!(rebuilt.timed_burn.years_burned, 2);
        assert_eq!(rebuilt.burn_reserve_address, Some(Address::from([3u8; 32])));
        assert!(rebuilt.team_vesting.is_some());
    }

    // --- C3/C4 tests (P2 schema-4) ---

    #[test]
    fn test_gap2_schema4_digest_includes_bns_field() {
        // Pin: the schema-4 digest covers bns_registry. None vs Some(default):
        // A different tag (0 vs 1) -> a different digest (forgery surface closed).
        let account_state = AccountState::new();
        let mut s1 = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 10,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        s1.schema_version = 4;
        let s2 = s1.clone();
        s1.bns_registry = None; // None vs Some(default) -> a different tag
        assert_ne!(s1.calculate_digest(), s2.calculate_digest());
    }

    #[test]
    fn count_prefix_binds_the_balance_nonce_boundary() {
        let account_state = AccountState::new();
        let mut a = StateSnapshotV2::from_state(&account_state, legacy_params(9));
        let k = Address::from([7u8; 32]);
        a.balances.insert(k, 5);
        let mut b = a.clone();
        b.balances.remove(&k);
        b.nonces.insert(k, 5);
        assert_ne!(
            a.calculate_digest(),
            b.calculate_digest(),
            "an entry moved from balances to nonces must change the digest"
        );
    }

    #[test]
    fn edited_legacy_blob_is_refused() {
        let account_state = AccountState::new();
        let mut snap = StateSnapshotV2::from_state(&account_state, legacy_params(9));
        snap.schema_version = 5;
        snap.reseal_after_manual_edit();
        snap.balances.insert(Address::from([9u8; 32]), 1_000);
        let blob = serde_json::to_vec(&snap).unwrap();
        assert!(StateSnapshotV2::from_bytes(&blob).is_err());
    }

    #[test]
    fn schema9_digest_binds_the_burned_total() {
        let account_state = AccountState::new();
        let mut a = StateSnapshotV2::from_state(&account_state, legacy_params(9));
        let mut b = a.clone();
        a.burned_total = 0;
        b.burned_total = 5;
        assert_ne!(a.calculate_digest(), b.calculate_digest());
        a.schema_version = 8;
        b.schema_version = 8;
        assert_eq!(a.calculate_digest(), b.calculate_digest());
    }

    #[test]
    fn schema5_digest_includes_identity_and_schema4_stays_exact() {
        // The bump is the mechanism: at version 5 None and Some(default) are
        // different tags and the digest moves; at version 4 the field cannot
        // be seen at all, which is what keeps every pinned pre-identity
        // digest reproducible byte for byte.
        let account_state = AccountState::new();
        let mut at5 = StateSnapshotV2::from_state(&account_state, legacy_params(9));
        at5.schema_version = 5;
        let mut at5b = at5.clone();
        at5.identity = None;
        at5b.identity = Some(crate::registry::IdentityRegistry::new());
        assert_ne!(at5.calculate_digest(), at5b.calculate_digest());

        let mut at4 = StateSnapshotV2::from_state(&account_state, legacy_params(9));
        at4.schema_version = 4;
        let mut at4b = at4.clone();
        at4.identity = None;
        at4b.identity = Some(crate::registry::IdentityRegistry::new());
        assert_eq!(
            at4.calculate_digest(),
            at4b.calculate_digest(),
            "a v4 digest must not notice a field that did not exist in v4"
        );
    }

    #[test]
    fn schema6_digest_includes_vault_and_schema5_stays_exact() {
        // The schema-5 bump's test, mirrored: the bump gates the field, so
        // version 6 notices None-vs-Some(default) and version 5 cannot see
        // the field at all - every pinned pre-vault digest stays exact.
        let account_state = AccountState::new();
        let mut at6 = StateSnapshotV2::from_state(&account_state, legacy_params(9));
        at6.schema_version = 6;
        let mut at6b = at6.clone();
        at6.vault = None;
        at6b.vault = Some(crate::socialfi::VaultRegistry::new());
        assert_ne!(at6.calculate_digest(), at6b.calculate_digest());

        let mut at5 = StateSnapshotV2::from_state(&account_state, legacy_params(9));
        at5.schema_version = 5;
        let mut at5b = at5.clone();
        at5.vault = None;
        at5b.vault = Some(crate::socialfi::VaultRegistry::new());
        assert_eq!(
            at5.calculate_digest(),
            at5b.calculate_digest(),
            "a v5 digest must not notice a field that did not exist in v5"
        );
    }

    /// A v5 blob that carries identity but no vault key still loads: the
    /// window covers it, the field defaults, and the seal verifies. This is
    /// the shape of the upgrade path every live node will take.
    #[test]
    fn a_schema5_blob_loads_and_claims_no_vault_state() {
        let mut account_state = AccountState::new();
        account_state.tokenomics.community = 777;
        let full = StateSnapshotV2::from_state(&account_state, legacy_params(51));
        let blob = as_legacy_blob(&full, SCHEMA6_KEYS, 5);
        let value: serde_json::Value = serde_json::from_slice(&blob).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.get("schema_version").unwrap().as_u64().unwrap(), 5);
        assert!(
            !obj.contains_key("vault"),
            "the v5 source blob carries the vault key it must not"
        );
        assert!(
            obj.contains_key("identity"),
            "stripping the v5 field with it would test the wrong migration"
        );

        let restored = StateSnapshotV2::from_bytes(&blob).unwrap();
        assert_eq!(
            restored.schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        );
        assert!(
            restored.vault.is_none(),
            "a field the blob never carried came back as data - fabrication, not migration"
        );
        assert!(
            restored.identity.is_some(),
            "the v5 field must survive intact"
        );
        assert!(restored.verify());
        let rebuilt = AccountState::from_snapshot_v2(&restored);
        assert_eq!(rebuilt.tokenomics.community, 777);
        assert!(
            rebuilt.vault.is_empty(),
            "restored state has no folders to show"
        );
    }

    #[test]
    fn test_gap2_legacy_schema3_vs_schema4_digest_differ() {
        let account_state = AccountState::new();
        let mut s = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 5,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        s.schema_version = 3;
        let legacy = s.calculate_digest();
        s.schema_version = 4;
        assert_ne!(legacy, s.calculate_digest());
    }

    #[test]
    fn test_gap1_allow_unsigned_ok() {
        let account_state = AccountState::new();
        let snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        assert!(snapshot.verify_authentic(None).is_ok());
    }

    #[test]
    fn bud_schema14_digest_binds_registry_and_refuses_legacy_unbound_state() {
        let mut snapshot = StateSnapshotV2::from_state(&AccountState::new(), legacy_params(1));
        assert_eq!(
            snapshot.schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        );
        assert!(snapshot.verify());
        let old_hash = snapshot.snapshot_hash.clone();
        snapshot
            .bud
            .as_mut()
            .expect("schema-14 snapshots carry B.U.D. registry")
            .set_validator_quota([7; 32], 1_024);
        assert_ne!(old_hash, snapshot.calculate_hash());
        assert!(!snapshot.verify(), "undigested quota edits must not verify");
        assert!(StateSnapshotV2::from_bytes(&snapshot.to_bytes()).is_err());

        snapshot.reseal_after_manual_edit();
        assert!(snapshot.verify(), "schema-14 digest binds the new value");
        let mut legacy = snapshot.clone();
        legacy.schema_version = 13;
        legacy.reseal_after_manual_edit();
        assert!(
            !legacy.verify(),
            "schema-13 cannot authenticate its B.U.D. payload"
        );
        assert!(legacy.migration_report().is_err());
        assert!(StateSnapshotV2::from_bytes(&legacy.to_bytes()).is_err());

        let mut missing = snapshot;
        missing.bud = None;
        missing.reseal_after_manual_edit();
        assert!(
            !missing.verify(),
            "schema-14 cannot silently default a missing registry"
        );
    }

    #[test]
    fn empty_schema13_bud_snapshot_remains_migratable() {
        let mut legacy = StateSnapshotV2::from_state(&AccountState::new(), legacy_params(1));
        legacy.schema_version = 13;
        legacy.reseal_after_manual_edit();
        assert!(legacy.verify());
        let migrated = StateSnapshotV2::from_bytes(&legacy.to_bytes())
            .expect("historical empty registry carries no unauthenticated B.U.D. data");
        assert_eq!(
            migrated.schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        );
        assert!(migrated.verify());
    }

    /// `RequireSigned` with no trust list to compare against means "signed by
    /// Anyone who can sign": a key generated a second ago clears it. A
    /// Signature proves the manifest was signed, never that the signer is one
    /// We trust, so the honest answer to "is this signer trusted?" is not
    /// "yes" when nobody said who to trust.
    #[test]
    fn test_require_signed_without_a_trust_list_is_refused() {
        use ed25519_dalek::SigningKey;
        let account_state = AccountState::new();
        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        snapshot.trust_policy = SnapshotTrustPolicy::RequireSigned;
        snapshot.snapshot_hash = snapshot.calculate_hash();

        let signing_key = SigningKey::from_bytes(&[2u8; 32]);
        let verifying_key = ed25519_dalek::VerifyingKey::from(&signing_key);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(verifying_key.as_bytes());
        snapshot.sign_manifest(&signing_key, pk);

        // The same signature still clears a list that names the key.
        assert!(snapshot.verify_authentic(Some(&[pk])).is_ok());
        assert_eq!(
            snapshot.verify_authentic(None).unwrap_err(),
            SnapshotAuthError::NoTrustList,
            "a RequireSigned manifest must not be cleared by an arbitrary key"
        );
    }

    #[test]
    fn test_gap1_require_signed_sign_verify_roundtrip() {
        use ed25519_dalek::SigningKey;
        let account_state = AccountState::new();
        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        snapshot.trust_policy = SnapshotTrustPolicy::RequireSigned;
        // The policy is inside the digest, so moving it invalidates the hash
        // the fixture was built with. Refresh it, or `verify_authentic`
        // returns DigestMismatch and never reaches the signer check this test
        // is about.
        snapshot.snapshot_hash = snapshot.calculate_hash();
        assert_eq!(
            snapshot.verify_authentic(None).unwrap_err(),
            SnapshotAuthError::MissingSigner
        );
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let verifying_key = ed25519_dalek::VerifyingKey::from(&signing_key);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(verifying_key.as_bytes());
        snapshot.sign_manifest(&signing_key, pk);
        assert!(snapshot.verify_authentic(Some(&[pk])).is_ok());
        assert_eq!(
            snapshot.verify_authentic(Some(&[[99u8; 32]])).unwrap_err(),
            SnapshotAuthError::SignerNotTrusted
        );
    }

    #[test]
    fn test_gap1_forged_signature_rejected() {
        use ed25519_dalek::{Signer, SigningKey};
        let account_state = AccountState::new();
        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        let wrong_key = SigningKey::from_bytes(&[2u8; 32]);
        let wrong_vk = ed25519_dalek::VerifyingKey::from(&wrong_key);
        let mut wrong_pk = [0u8; 32];
        wrong_pk.copy_from_slice(wrong_vk.as_bytes());
        let wrong_sig = wrong_key.sign(b"wrong-message").to_bytes();
        snapshot.manifest_signer = Some(wrong_pk);
        snapshot.manifest_signature = Some(wrong_sig.to_vec());
        snapshot.trust_policy = SnapshotTrustPolicy::RequireSigned;
        // Same reason as above: the digest covers the policy, so the fixture
        // has to be self-consistent before a signature can be the thing that
        // fails.
        snapshot.snapshot_hash = snapshot.calculate_hash();
        assert_eq!(
            snapshot.verify_authentic(Some(&[wrong_pk])).unwrap_err(),
            SnapshotAuthError::SignatureInvalid
        );
    }

    /// Signing must leave the snapshot self-consistent.
    ///
    /// This pins the failure mode that appeared the moment `trust_policy`
    /// entered the digest. `sign_manifest` computed the digest, signed it,
    /// and only then set the policy: the signature was over one field set
    /// and `snapshot_hash` described another. `verify_authentic` calls
    /// `verify()` first, so it returned `DigestMismatch` and never reached
    /// the signature it had been given, which reads from the outside as a
    /// corrupt snapshot rather than a broken signer.
    ///
    /// The general shape is worth naming, because the next field added to
    /// the digest will hit it again: any writer that mutates a hashed field
    /// after hashing has signed something that no longer exists. The
    /// assertion below is deliberately about the round trip rather than
    /// about field order, so it keeps holding whatever else joins the digest.
    #[test]
    fn signing_leaves_the_digest_consistent_with_what_was_signed() {
        use ed25519_dalek::SigningKey;
        let account_state = AccountState::new();
        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        let signing_key = SigningKey::from_bytes(&[3u8; 32]);
        let pk = signing_key.verifying_key().to_bytes();
        snapshot.sign_manifest(&signing_key, pk);

        assert!(
            snapshot.verify(),
            "sign_manifest moved a hashed field, so the stored hash must be \
             refreshed; otherwise the snapshot reports itself corrupt"
        );
        assert_eq!(
            snapshot.trust_policy,
            SnapshotTrustPolicy::RequireSigned,
            "signing a manifest is what makes the signature mandatory"
        );
        assert!(
            snapshot.verify_authentic(Some(&[pk])).is_ok(),
            "the bytes that were signed and the bytes that get verified must \
             be the same bytes"
        );

        // The canary: the digest still has to cover the policy. If this
        // stops failing, the field left the digest and the downgrade attack
        // is open again.
        snapshot.trust_policy = SnapshotTrustPolicy::AllowUnsigned;
        assert!(
            !snapshot.verify(),
            "trust_policy must stay inside the digest"
        );
    }

    /// Downgrading the trust policy must break the digest.
    ///
    /// `verify_authentic` reads `trust_policy` to decide whether a signature
    /// is required at all, and the field was not hashed into
    /// `calculate_digest`. Flipping `RequireSigned` to `AllowUnsigned` on a
    /// snapshot whose digest already matched made `verify_authentic` return
    /// `Ok(())` at the first match arm, without ever reading
    /// `manifest_signer` or `manifest_signature`. The requirement could be
    /// removed by exactly the party it existed to constrain.
    #[test]
    fn a_downgraded_trust_policy_no_longer_verifies() {
        let account_state = AccountState::new();
        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        snapshot.trust_policy = SnapshotTrustPolicy::RequireSigned;
        snapshot.snapshot_hash = snapshot.calculate_hash();
        assert!(
            snapshot.verify(),
            "the fixture must be self-consistent, or the negative proves nothing"
        );

        // The attack: keep every byte, weaken only the policy.
        snapshot.trust_policy = SnapshotTrustPolicy::AllowUnsigned;
        assert!(
            !snapshot.verify(),
            "the policy that decides whether a signature is needed must be \
             inside the digest it protects, or an unsigned snapshot can be \
             passed off as one that was never required to be signed"
        );
        assert_eq!(
            snapshot.verify_authentic(None).unwrap_err(),
            SnapshotAuthError::DigestMismatch,
            "the downgrade must be refused before the policy is consulted"
        );
    }

    /// Dropping a spent nullifier must break the digest.
    ///
    /// `note_registry` holds `spent_nullifiers`, which is the replay
    /// protection for private transfers. Every other registry on this struct
    /// was hashed into the digest and this one was not, so a peer serving a
    /// snapshot could remove nullifiers and the snapshot still verified. A
    /// nullifier that is absent has not been spent, so the notes it retired
    /// become spendable again: double-spend of private value with no forged
    /// signature anywhere.
    #[test]
    fn removing_a_spent_nullifier_no_longer_verifies() {
        let mut account_state = AccountState::new();
        account_state
            .note_registry
            .insert_note_for_owner(budlum_note_packing::hash_from_field(7), Address::zero())
            .expect("a fresh registry accepts a note");

        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        assert!(snapshot.verify(), "the fixture must verify as issued");

        // The attack: serve the same snapshot with the note registry emptied.
        snapshot.note_registry = Some(crate::privacy::L1NoteRegistry::new());
        assert!(
            !snapshot.verify(),
            "the note registry crossed the wire outside the digest, so a peer \
             could drop nullifiers and the snapshot still verified"
        );
    }

    /// The `PoA` admission records and the compliance ledger cross the wire
    /// INSIDE the digest: a peer that empties an
    /// admission set or drops a freeze invalidates the snapshot instead of
    /// quietly unpermissioning a domain or clearing a gate.
    #[test]
    fn the_poa_gate_state_crosses_the_wire_inside_the_digest() {
        use crate::core::account::AccountState;
        let mut st = AccountState::new();
        st.poa_onboarding
            .add_admin(0, crate::core::address::Address::from([1u8; 32]));
        let mut snapshot = StateSnapshotV2::from_state(
            &st,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "b".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        assert!(snapshot.verify(), "the fixture must verify as issued");

        // The attack: serve the same snapshot with the admission records
        // emptied. No reseal - the stored digest is the issuer's.
        snapshot.poa_onboarding = Some(crate::registry::poa_onboarding::PoAOnboarding::new());
        assert!(
            !snapshot.verify(),
            "the admission records crossed the wire outside the digest"
        );
    }

    /// The signature fields stay outside, and must.
    ///
    /// Guarding the fix from the obvious overcorrection. `manifest_signature`
    /// and `manifest_signer` are the signature over this digest, and
    /// `snapshot_hash` is the digest; hashing any of them defines a value
    /// that cannot be computed.
    #[test]
    fn the_signature_over_the_digest_is_not_inside_it() {
        let account_state = AccountState::new();
        let mut snapshot = StateSnapshotV2::from_state(
            &account_state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "h".into(),
                genesis_hash: "g".into(),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "f".into(),
                finality_certificates: vec![],
            },
        );
        let before = snapshot.calculate_digest();

        snapshot.manifest_signer = Some([3u8; 32]);
        snapshot.manifest_signature = Some(vec![9u8; 64]);
        assert_eq!(
            snapshot.calculate_digest(),
            before,
            "signing a snapshot must not change the digest that was signed"
        );
    }
    // --- Debt G: real legacy-blob migration tests (schema 2 -> 4 and 3 -> 4) ---
    //
    // The migration tests so far took a schema-4 production and rewound the version
    // number by hand: the blob CARRIED every new field, so the `serde(default)`
    // fill was never exercised. In a real schema-2/3 disk record those fields
    // are not present as bytes; what migration promises is exactly the
    // behaviour against that absence. The two test blobs are therefore built by
    // `serde_json` surgery: the field key is entirely ABSENT from the source blob.
    // The red evidence was taken in an isolated vault (the pd vault): an importer without the bump line
    // reported "migration done" while leaving the version at 2 and the test
    // failed; the variant with the bump passed the same test.

    /// The shared parameter bundle used by the test setup.
    fn legacy_params(height: u64) -> StateSnapshotV2Params {
        StateSnapshotV2Params {
            height,
            block_hash: "block-digest".into(),
            genesis_hash: "genesis-digest".into(),
            chain_id: 42,
            finalized_height: 0,
            finalized_hash: "fin-digest".into(),
            finality_certificates: vec![],
        }
    }

    /// Present `snapshot` as an old on-disk blob: the given keys are
    /// DELETES it from the serialized record and rewinds the version number.
    /// The deleted key is absent from the blob as bytes; the `serde(default)` fill-in
    /// can only be exercised with such a blob.
    fn as_legacy_blob(snapshot: &StateSnapshotV2, drop_keys: &[&str], version: u32) -> Vec<u8> {
        let mut value = serde_json::to_value(snapshot).unwrap();
        let obj = value.as_object_mut().unwrap();
        for key in drop_keys {
            obj.remove(*key);
        }
        obj.insert(
            "schema_version".to_string(),
            serde_json::Value::from(version),
        );
        // An honest old blob carries the digest of its own schema; a loader
        // refuses one that does not.
        let mut sealed: StateSnapshotV2 = serde_json::from_value(value.clone()).unwrap();
        sealed.reseal_after_manual_edit();
        value["snapshot_hash"] = serde_json::Value::from(sealed.snapshot_hash);
        serde_json::to_vec(&value).unwrap()
    }

    /// All keys of the schema-3 and schema-4 change (including `budlumxyz`,
    /// which is serialised into the blob as `hub`).
    const SCHEMA3_AND_4_KEYS: &[&str] = &[
        "tokenomics",
        "tokenomics_burn",
        "registry",
        "liveness",
        "invalid_votes",
        "bns_registry",
        "nft_registry",
        "marketplace",
        "hub",
        "governance",
        "ai_registry",
        "note_registry",
        "bridge_state",
        "message_registry",
        "external_roots",
        "external_bond_escrow",
        "proof_market",
        "manifest_signer",
        "manifest_signature",
        "trust_policy",
        "poa_onboarding",
    ];

    /// Only the keys of the schema-4 change.
    const SCHEMA4_ONLY_KEYS: &[&str] = &["manifest_signer", "manifest_signature", "trust_policy"];

    /// `PoA` admission records: a field added with `#[serde(default)]`.
    ///
    /// It shipped WITHOUT a version bump, on the argument that absence
    /// defaults to an empty record ("not permissioned"), which is the truth
    /// of old snapshots.overrode that: the records are
    /// consensus gate state, and a field crossing the wire outside the
    /// digest is a field a peer can empty without invalidating the
    /// snapshot - the same forgery surface the note-registry lesson closed.
    /// The key still ships at schema 4 (old blobs carry it, the legacy-blob
    /// fixtures assert that); the VALUE enters the digest at schema 7.
    ///
    /// The derived set (`poa_admitted`) is NOT HERE and must not be: it is recomputed from the records
    /// at every block close. Had it been written to the snapshot, a hand-edited
    /// snapshot could carry an admission set its own records do not support.
    const POA_ADMISSION_KEYS: &[&str] = &["poa_onboarding"];

    /// The schema-5 bump: the identity registry. Inside the digest from
    /// version 5 on, outside at 4 and below - so old blobs must also lack
    /// the KEY, not merely the value, and each legacy-blob test below drops
    /// this from its assembled blob to keep that premise true.
    const SCHEMA5_KEYS: &[&str] = &["identity"];
    /// The schema-6 bump's key: dropped from every old-blob the trio
    /// assembles, exactly as identity's was for the schema-5 change.
    const SCHEMA6_KEYS: &[&str] = &["vault"];
    /// The schema-9 bump's key: the lifetime burned total, digested from
    /// schema 9. Old blobs lack the key and it restores as zero - "nothing
    /// was ever recorded burned", which under-counts rather than fabricates.
    const SCHEMA9_KEYS: &[&str] = &["burned_total"];

    /// Only the keys of the schema-10 change.
    const SCHEMA10_KEYS: &[&str] = &["settlement"];

    /// Only the keys of the schema-11 change.
    const SCHEMA11_KEYS: &[&str] = &["scheme_registry"];

    /// Only the keys of the schema-12 change.
    const SCHEMA12_KEYS: &[&str] = &["reward_pool_enabled"];

    /// Only the keys of the schema-13 change.
    const SCHEMA13_KEYS: &[&str] = &["validator_directory"];
    const SCHEMA14_KEYS: &[&str] = &["bud"];
    /// Quantum-account registry: the schema-16 change.
    const SCHEMA16_KEYS: &[&str] = &["quantum_accounts"];
    /// Shared-pool deposit escrow: the schema-17 change.
    const SCHEMA17_KEYS: &[&str] = &["pool_deposit_escrow", "pool_deposit_rows"];
    /// Account policies: the schema-18 change.
    const SCHEMA18_KEYS: &[&str] = &["auth_policies"];
    /// The execution layer and the rest of the account leaf: the schema-19
    /// change.
    const SCHEMA19_KEYS: &[&str] = &[
        "execution_state",
        "account_frac_attos",
        "account_auth_programs",
    ];

    /// Fields rooted in schema-2: known to the old release too, and not a single byte
    /// the fields it must not lose. `snapshot_hash` is deliberately outside:
    /// the seal is recomputed because the version changed.
    const SCHEMA2_FIELDS: &[&str] = &[
        "height",
        "block_hash",
        "genesis_hash",
        "chain_id",
        "created_at",
        "balances",
        "nonces",
        "finalized_height",
        "finalized_hash",
        "validators",
        "unbonding_queue",
        "finality_certificates",
        "epoch_index",
        "last_epoch_time",
        "base_fee",
        "block_reward",
        "bridge_root",
        "message_root",
        "settlement_root",
        "global_header_summary",
    ];

    /// Are the JSON values of the given fields byte-identical across two snapshots.
    /// Compares field by field so a loss is reported by field name.
    fn assert_fields_preserved(before: &StateSnapshotV2, after: &StateSnapshotV2, fields: &[&str]) {
        let a = serde_json::to_value(before).unwrap();
        let b = serde_json::to_value(after).unwrap();
        for field in fields {
            let av = a
                .get(*field)
                .unwrap_or_else(|| panic!("field missing at the source: {field}"));
            let bv = b
                .get(*field)
                .unwrap_or_else(|| panic!("field missing at the target: {field}"));
            assert_eq!(av, bv, "migration lost this field: {field}");
        }
    }

    /// A state with every schema-2 field populated: an empty-set round trip
    /// proves nothing, because empty -> empty is the same result under both behaviours.
    fn schema2_filled_state() -> AccountState {
        let a1 = Address::from([1u8; 32]);
        let a2 = Address::from([2u8; 32]);
        let mut account_state = AccountState::new();
        account_state.add_balance(&a1, 500);
        account_state.add_balance(&a2, 300);
        account_state.get_or_create(&a1).nonce = 7;
        account_state
            .validators
            .insert(a1, crate::core::account::Validator::new(a1, 1_000));
        account_state
            .unbonding_queue
            .push(crate::core::account::UnbondingEntry {
                address: a2,
                amount: 9,
                release_epoch: 11,
            });
        account_state.epoch_index = 3;
        account_state.last_epoch_time = 99;
        account_state.base_fee = 10;
        account_state.bridge_root = [1u8; 32];
        account_state.message_root = [2u8; 32];
        account_state.settlement_root = [3u8; 32];
        account_state.global_header_summary = [4u8; 32];
        account_state
    }

    fn schema2_cert() -> FinalityCert {
        FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 1,
            checkpoint_height: 2,
            checkpoint_hash: "cp".into(),
            agg_sig_bls: vec![1, 2, 3],
            bitmap: vec![0u8],
            set_hash: "set".into(),
            seat_table_version: 0,
        }
    }

    /// A lock on the serialised field set: adding a new field to
    /// this test must fail when a field is added, because the "every field" claim of the two
    /// old-blob tests only holds if this list is current. Whoever adds a field:
    /// add that field's behaviour to both old-blob tests, then update
    /// this list. (Canary: it fails when a field is added, and when one is removed.)
    #[test]
    fn the_migration_tests_cover_every_serialized_field() {
        let account_state = AccountState::new();
        let snapshot = StateSnapshotV2::from_state(&account_state, legacy_params(1));
        let value = serde_json::to_value(&snapshot).unwrap();
        let keys: std::collections::BTreeSet<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let expected: std::collections::BTreeSet<&str> = [
            "schema_version",
            "height",
            "block_hash",
            "genesis_hash",
            "chain_id",
            "created_at",
            "balances",
            "nonces",
            "finalized_height",
            "finalized_hash",
            "validators",
            "unbonding_queue",
            "finality_certificates",
            "epoch_index",
            "last_epoch_time",
            "base_fee",
            "block_reward",
            "bridge_root",
            "message_root",
            "settlement_root",
            "global_header_summary",
            // the schema-3 wave
            "tokenomics",
            "tokenomics_burn",
            "registry",
            "liveness",
            "invalid_votes",
            "bns_registry",
            "nft_registry",
            "marketplace",
            "hub",
            "governance",
            "ai_registry",
            "note_registry",
            "bridge_state",
            "message_registry",
            "external_roots",
            "external_bond_escrow",
            "proof_market",
            // the schema-4 wave
            "manifest_signer",
            "manifest_signature",
            "trust_policy",
            // admission records (a serde-default field with no version bump)
            "poa_onboarding",
            // compliance ledger (schema-7 bump: default-filled AND digested)
            "poa_compliance",
            // lifetime burned total (schema-9 bump: default-filled AND digested)
            "burned_total",
            // settlement registries (schema-10 bump: default-filled AND digested)
            "settlement",
            // scheme and suite statuses (schema-11 bump: default-filled AND digested)
            "scheme_registry",
            // the reward-pool flag (schema-12 bump: default-filled AND digested)
            "reward_pool_enabled",
            // validator directory (schema-13 bump: default-filled AND digested)
            "validator_directory",
            // B.U.D. registry (schema-14 digest; carried unbound in 13)
            "bud",
            // quantum-account registry (schema-16 bump: default-filled AND digested)
            "quantum_accounts",
            // shared-pool deposit escrow (schema-17 bump: default-filled AND digested)
            "pool_deposit_escrow",
            "pool_deposit_rows",
            // account policies (schema-18 bump: default-filled AND digested)
            "auth_policies",
            // the execution layer and the rest of the account leaf (schema-19
            // bump: default-filled AND digested)
            "execution_state",
            "account_frac_attos",
            "account_auth_programs",
            // identity registry (schema-5 bump: default-filled AND digested)
            "identity",
            // vault folder registry (schema-6 bump: same discipline)
            "vault",
            // the digest itself: recomputed when the version changes
            "snapshot_hash",
        ]
        .into_iter()
        .collect();
        assert_eq!(
            keys, expected,
            "the StateSnapshotV2 field set changed: extend both legacy-blob tests in the same edit"
        );
    }

    /// A schema-2 blob: the new fields are entirely absent and the old ones are
    /// filled.
    ///
    /// Locks two distinctions together: (1) every schema-2 field PRESENT in the blob
    /// is preserved byte for byte after migration (no data loss), (2) every new field ABSENT
    /// from the blob returns empty/default - that means "the feature was not active then",
    /// not that data was lost. The second side of the distinction can only be measured when the source blob
    /// is proved to genuinely lack the key; the test asserts that
    /// as well.
    #[test]
    fn a_legacy_schema2_blob_migrates_without_losing_any_v2_field() {
        let mut account_state = schema2_filled_state();
        account_state.tokenomics.block_reward = 777;
        let mut params = legacy_params(42);
        params.finality_certificates = vec![schema2_cert()];
        let full = StateSnapshotV2::from_state(&account_state, params);

        let blob = as_legacy_blob(
            &full,
            &[
                SCHEMA3_AND_4_KEYS,
                SCHEMA5_KEYS,
                SCHEMA6_KEYS,
                SCHEMA9_KEYS,
                SCHEMA10_KEYS,
                SCHEMA11_KEYS,
                SCHEMA12_KEYS,
                SCHEMA13_KEYS,
                SCHEMA14_KEYS,
                SCHEMA16_KEYS,
                SCHEMA17_KEYS,
                SCHEMA18_KEYS,
                SCHEMA19_KEYS,
            ]
            .concat(),
            2,
        );
        // Premise: the blob really behaves like a schema-2 record - the new
        // field keys are absent as bytes.
        let value: serde_json::Value = serde_json::from_slice(&blob).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.get("schema_version").unwrap().as_u64().unwrap(), 2);
        for key in &[
            SCHEMA3_AND_4_KEYS,
            SCHEMA5_KEYS,
            SCHEMA6_KEYS,
            SCHEMA9_KEYS,
            SCHEMA10_KEYS,
            SCHEMA11_KEYS,
            SCHEMA12_KEYS,
            SCHEMA13_KEYS,
            SCHEMA14_KEYS,
            SCHEMA16_KEYS,
            SCHEMA17_KEYS,
            SCHEMA18_KEYS,
            SCHEMA19_KEYS,
        ]
        .concat()
        {
            assert!(
                !obj.contains_key(*key),
                "the source blob contains a key it must not have: {key}"
            );
        }

        let restored = StateSnapshotV2::from_bytes(&blob).unwrap();

        // Bump: the two versions must be observable as distinct.
        assert_eq!(
            restored.schema_version, CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION,
            "without the 2->4 bump, the claim that a migration happened is a lie"
        );
        // Preservation side: every field schema-2 knows survives byte for byte.
        assert_fields_preserved(&full, &restored, SCHEMA2_FIELDS);
        // Default side: what is absent from the blob returns as "was not active".
        assert!(
            restored.tokenomics_burn.is_none()
                && restored.registry.is_none()
                && restored.liveness.is_none()
                && restored.invalid_votes.is_none()
                && restored.bns_registry.is_none()
                && restored.nft_registry.is_none()
                && restored.marketplace.is_none()
                && restored.budlumxyz.is_none()
                && restored.governance.is_none()
                && restored.ai_registry.is_none()
                && restored.note_registry.is_none()
                && restored.bridge_state.is_none()
                && restored.message_registry.is_none()
                && restored.external_roots.is_none()
                && restored.proof_market.is_none()
                && restored.identity.is_none()
                && restored.vault.is_none()
                && restored.settlement.is_none()
                && restored.manifest_signer.is_none()
                && restored.manifest_signature.is_none(),
            "a field never present in the blob came back as data; that is not loss, it is fabrication"
        );
        assert_eq!(restored.trust_policy, SnapshotTrustPolicy::AllowUnsigned);
        assert_eq!(
            restored.burned_total, 0,
            "the schema-9 burned total was fabricated from a blob that never carried it"
        );
        assert_eq!(
            serde_json::to_value(restored.tokenomics).unwrap(),
            serde_json::to_value(crate::tokenomics::TokenomicsParams::default()).unwrap(),
            "tokenomics absent from the blob must fall back to the default"
        );
        // The seal must be recomputed and consistent with itself.
        assert!(
            restored.verify(),
            "after the bump the snapshot is inconsistent with its own digest"
        );
    }

    /// A schema-3 blob: the v3 fields CARRY data, the v4 fields are absent.
    ///
    /// The other half of the loss distinction: when the same `serde(default)`
    /// field is present and carries data, it must deliver that data verbatim.
    /// The previous test locks the never-carried side, this one the carried side.
    #[test]
    fn a_legacy_schema3_blob_migrates_keeping_v3_data_and_defaulting_v4() {
        let mut account_state = schema2_filled_state();
        account_state.tokenomics.community = 777;
        account_state.timed_burn.years_burned = 2;
        account_state.burn_reserve_address = Some(Address::from([3u8; 32]));
        account_state.team_vesting = Some((
            Address::from([4u8; 32]),
            crate::tokenomics::VestingSchedule {
                total: 5_000,
                start_epoch: 1,
                cliff_epochs: 2,
                duration_epochs: 3,
            },
        ));
        let a1 = Address::from([1u8; 32]);
        account_state
            .registry
            .register_validator(a1, 1_000, 0)
            .unwrap();
        account_state
            .governance
            .create_proposal(
                a1,
                crate::core::governance::ProposalType::ParameterUpdate(
                    "min_stake".into(),
                    "5000".into(),
                ),
                0,
                10,
            )
            .unwrap();
        account_state
            .note_registry
            .insert_note_for_owner(budlum_note_packing::hash_from_field(9), Address::zero())
            .expect("a fresh record accepts the note");
        let mut params = legacy_params(64);
        params.finality_certificates = vec![schema2_cert()];
        let full = StateSnapshotV2::from_state(&account_state, params);

        let blob = as_legacy_blob(
            &full,
            &[
                SCHEMA4_ONLY_KEYS,
                SCHEMA5_KEYS,
                SCHEMA6_KEYS,
                SCHEMA9_KEYS,
                SCHEMA10_KEYS,
                SCHEMA11_KEYS,
                SCHEMA12_KEYS,
                SCHEMA13_KEYS,
                SCHEMA14_KEYS,
                SCHEMA16_KEYS,
                SCHEMA17_KEYS,
                SCHEMA18_KEYS,
                SCHEMA19_KEYS,
            ]
            .concat(),
            3,
        );
        let value: serde_json::Value = serde_json::from_slice(&blob).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.get("schema_version").unwrap().as_u64().unwrap(), 3);
        for key in &[
            SCHEMA4_ONLY_KEYS,
            SCHEMA5_KEYS,
            SCHEMA6_KEYS,
            SCHEMA9_KEYS,
            SCHEMA10_KEYS,
            SCHEMA11_KEYS,
            SCHEMA12_KEYS,
            SCHEMA13_KEYS,
            SCHEMA14_KEYS,
            SCHEMA16_KEYS,
            SCHEMA17_KEYS,
            SCHEMA18_KEYS,
            SCHEMA19_KEYS,
        ]
        .concat()
        {
            assert!(
                !obj.contains_key(*key),
                "the source blob carries a v4 key it must not: {key}"
            );
        }

        let restored = StateSnapshotV2::from_bytes(&blob).unwrap();
        assert_eq!(
            restored.schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        );
        assert!(
            restored.identity.is_none(),
            "the schema-5 identity field was fabricated from a blob that never carried it"
        );
        assert!(
            restored.vault.is_none(),
            "the schema-6 vault field was fabricated from a blob that never carried it"
        );
        assert_eq!(
            restored.burned_total, 0,
            "the schema-9 burned total was fabricated from a blob that never carried it"
        );
        assert!(
            restored.settlement.is_none(),
            "the schema-10 settlement registries were fabricated from a blob that never carried them"
        );
        // Every v2 and v3 field is carried over with its data.
        let mut preserved = SCHEMA2_FIELDS.to_vec();
        preserved.extend([
            "tokenomics",
            "tokenomics_burn",
            "registry",
            "liveness",
            "invalid_votes",
            "bns_registry",
            "nft_registry",
            "marketplace",
            "hub",
            "governance",
            "ai_registry",
            "note_registry",
            "bridge_state",
            "message_registry",
            "external_roots",
            "external_bond_escrow",
            "proof_market",
        ]);
        assert_fields_preserved(&full, &restored, &preserved);
        // The v4 wave falls back to its defaults.
        assert!(restored.manifest_signer.is_none());
        assert!(restored.manifest_signature.is_none());
        assert_eq!(restored.trust_policy, SnapshotTrustPolicy::AllowUnsigned);
        assert!(restored.verify());
        // On chain: when the state is restored the data must still be there.
        let rebuilt = AccountState::from_snapshot_v2(&restored);
        assert_eq!(rebuilt.tokenomics.community, 777);
        assert_eq!(rebuilt.governance.proposals.len(), 1);
        assert_eq!(rebuilt.timed_burn.years_burned, 2);
    }

    /// A blob without `PoA` admission records (still a valid schema-4 snapshot,
    /// because the version was not bumped).
    ///
    /// What this migration path must lock is not a data move but a
    /// **security assumption**: when a snapshot carrying no `PoA` admission
    /// record is restored, the domain **must not be treated as permissioned**.
    /// Otherwise a chain opened from an old snapshot looks like a permissioned
    /// domain where nobody has been admitted, and can never produce a block.
    ///
    /// We also verify here that the derived set is absent from the snapshot: it
    /// is recomputed from the records.
    #[test]
    fn a_snapshot_without_admission_records_does_not_look_permissioned() {
        let mut account_state = AccountState::new();
        account_state.tokenomics.community = 777;
        let full = StateSnapshotV2::from_state(&account_state, legacy_params(64));

        let blob = as_legacy_blob(
            &full,
            &[
                POA_ADMISSION_KEYS,
                SCHEMA5_KEYS,
                SCHEMA6_KEYS,
                SCHEMA10_KEYS,
                SCHEMA11_KEYS,
                SCHEMA12_KEYS,
                SCHEMA13_KEYS,
                SCHEMA14_KEYS,
                SCHEMA16_KEYS,
                SCHEMA17_KEYS,
                SCHEMA18_KEYS,
                SCHEMA19_KEYS,
            ]
            .concat(),
            4,
        );
        let value: serde_json::Value = serde_json::from_slice(&blob).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.get("schema_version").unwrap().as_u64().unwrap(), 4);
        for key in &[
            POA_ADMISSION_KEYS,
            SCHEMA5_KEYS,
            SCHEMA6_KEYS,
            SCHEMA10_KEYS,
            SCHEMA11_KEYS,
            SCHEMA12_KEYS,
            SCHEMA13_KEYS,
            SCHEMA14_KEYS,
            SCHEMA16_KEYS,
            SCHEMA17_KEYS,
            SCHEMA18_KEYS,
            SCHEMA19_KEYS,
        ]
        .concat()
        {
            assert!(
                !obj.contains_key(*key),
                "the source blob carries an acceptance key it must not: {key}"
            );
        }
        assert!(
            !obj.contains_key("poa_admitted"),
            "the derived admission set leaked into the snapshot: it must be computed from the records"
        );

        let restored = StateSnapshotV2::from_bytes(&blob).unwrap();
        assert_eq!(
            restored.schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        );
        assert!(
            restored.poa_onboarding.is_none(),
            "a missing admission record falls back to the default"
        );
        assert!(
            restored.identity.is_none(),
            "the schema-5 identity field was fabricated from a v4 blob that never carried it"
        );
        assert!(
            restored.vault.is_none(),
            "the schema-6 vault field was fabricated from a v4 blob that never carried it"
        );
        assert!(restored.verify());

        let rebuilt = AccountState::from_snapshot_v2(&restored);
        assert_eq!(rebuilt.tokenomics.community, 777);
        assert!(
            !rebuilt.poa_is_permissioned(0),
            "an old snapshot without admission records showed the domain as permissioned: the chain would be born open"
        );
        assert!(rebuilt.poa_admitted_addresses(0).is_empty());
    }

    /// Versions just outside the supported window are fail-closed.
    ///
    /// The window is `[2, 4]`; the closure must stay identical one below and one above
    /// the edge, otherwise when the window shifts a version that must be refused
    /// loads silently. It also locks the refusal message: the reason for staying
    /// closed is the text `"staged migration hook rejected"`, and the quarantine
    /// decision in the loader relies on that class.
    #[test]
    fn the_migration_hook_rejects_versions_just_outside_the_supported_window() {
        let account_state = AccountState::new();
        let snapshot = StateSnapshotV2::from_state(&account_state, legacy_params(1));
        for version in [
            0u32,
            MIN_SUPPORTED_STATE_SNAPSHOT_SCHEMA_VERSION - 1,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION + 1,
            u32::MAX,
        ] {
            let blob = as_legacy_blob(&snapshot, &[], version);
            let Err(err) = StateSnapshotV2::from_bytes(&blob) else {
                panic!("version {version} should have been refused");
            };
            assert!(
                err.contains("staged migration hook rejected"),
                "unexpected refusal class (version {version}): {err}"
            );
        }
    }

    #[test]
    fn schema9_gates_external_bond_escrow_digest_without_breaking_legacy_snapshots() {
        let state = AccountState::new();
        let mut s9_none = StateSnapshotV2::from_state(&state, legacy_params(1));
        s9_none.external_bond_escrow = None;
        s9_none.snapshot_hash = hex::encode(s9_none.calculate_digest());

        let mut escrow = BTreeMap::new();
        escrow.insert(Address::from([5u8; 32]), 1_000);
        let mut s9_populated = s9_none.clone();
        s9_populated.external_bond_escrow = Some(escrow);
        assert!(
            !s9_populated.verify(),
            "schema 9 digest must commit external_bond_escrow"
        );

        let mut s8_a = s9_none;
        s8_a.schema_version = 8;
        let digest_a = s8_a.calculate_digest();
        let mut s8_b = s9_populated;
        s8_b.schema_version = 8;
        assert_eq!(
            digest_a,
            s8_b.calculate_digest(),
            "pre-schema-9 snapshots must ignore external_bond_escrow so stored digests remain valid"
        );
    }

    #[test]
    fn schema17_gates_pool_deposit_escrow_digest_without_breaking_legacy_snapshots() {
        let state = AccountState::new();
        let mut s17_none = StateSnapshotV2::from_state(&state, legacy_params(1));
        s17_none.pool_deposit_escrow = None;
        s17_none.pool_deposit_rows = None;
        s17_none.snapshot_hash = hex::encode(s17_none.calculate_digest());

        let mut escrow = BTreeMap::new();
        escrow.insert(Address::from([6u8; 32]), 100_000);
        let mut rows = BTreeMap::new();
        rows.insert(
            "identity-record:aa".to_string(),
            (Address::from([6u8; 32]), 100_000u64),
        );
        let mut s17_populated = s17_none.clone();
        s17_populated.pool_deposit_escrow = Some(escrow);
        s17_populated.pool_deposit_rows = Some(rows);
        assert!(
            !s17_populated.verify(),
            "schema 17 digest must commit pool_deposit_escrow"
        );

        let mut s16_a = s17_none;
        s16_a.schema_version = 16;
        let digest_a = s16_a.calculate_digest();
        let mut s16_b = s17_populated;
        s16_b.schema_version = 16;
        assert_eq!(
            digest_a,
            s16_b.calculate_digest(),
            "pre-schema-17 snapshots must ignore pool_deposit_escrow so stored digests remain valid"
        );
    }

    /// A populated state whose stored roots are the roots of its registries,
    /// so a restore of its snapshot can reach the same state root.
    fn restorable_state() -> AccountState {
        let member = Address::from([1; 32]);
        let mut state = AccountState::new();
        state.add_balance(&member, 500);
        state.add_balance(&Address::from([2; 32]), 300);
        state.get_or_create(&member).nonce = 7;
        state
            .validators
            .insert(member, crate::core::account::Validator::new(member, 1_000));
        state
            .unbonding_queue
            .push(crate::core::account::UnbondingEntry {
                address: Address::from([2; 32]),
                amount: 9,
                release_epoch: 11,
            });
        state.epoch_index = 3;
        state.last_epoch_time = 99;
        state.base_fee = 10;
        state.bridge_root = state.bridge_state.root();
        state.message_root = state.message_registry.root();
        state
    }

    /// A state that uses everything the schema-19 group carries: contract
    /// namespaces, a deploy freeze, a moved UEL base fee, a storage deposit
    /// rate, an alias, sub-atom balances and a program account that holds no
    /// balance at all.
    fn state_with_execution_layer() -> AccountState {
        use crate::execution::coordinator::state::{NS_EVM_ACCOUNT, NS_EVM_CODE, NS_EVM_STORAGE};
        let holder = Address::from([0x31; 32]);
        let dust_only = Address::from([0x32; 32]);
        let program_account = Address::from([0x33; 32]);
        let mut state = restorable_state();
        state.add_balance(&holder, 9_000);
        state.get_or_create(&holder).frac_attos = 999_999_999_999;
        state.get_or_create(&dust_only).frac_attos = 1;
        state.get_or_create(&program_account).auth_program_hash = Some([0x44; 32]);
        let rows: [(&str, Vec<u8>, Vec<u8>); 3] = [
            (NS_EVM_ACCOUNT, vec![0x51; 20], vec![1, 2, 3]),
            (NS_EVM_CODE, vec![0x52; 32], vec![0x60, 0x00, 0xFE]),
            (NS_EVM_STORAGE, vec![0x53; 52], vec![0; 32]),
        ];
        for (namespace, key, value) in rows {
            state
                .execution_state
                .write(namespace, &key, Some(value.as_slice()))
                .expect("a canonical namespace accepts the write");
        }
        state
            .execution_state
            .ensure_alias_registered(&holder, budlum_uel_abi::EeId::EVM)
            .expect("the first alias of an address is free");
        state
            .execution_state
            .set_deploy_enabled(budlum_uel_abi::EeId::SVM, false);
        state.execution_state.base_fee_per_bgu_attos = 77;
        state.execution_state.set_storage_deposit_rate(3);
        state
    }

    /// The bug: `from_snapshot_v2` restored an empty execution state, zero
    /// sub-atom balances and no authorization program, all three of which are
    /// under the state root. The restore path compares roots, so every
    /// snapshot of a chain that had used any of them was refused, after the
    /// pruning that relied on it had deleted the blocks.
    ///
    /// The snapshot goes through its wire form, because a field that survives
    /// in memory and not in JSON would pass a shorter test.
    #[test]
    fn a_restored_state_keeps_the_execution_layer_and_the_state_root() {
        let mut original = state_with_execution_layer();
        let want = original.calculate_state_root();
        let snapshot = StateSnapshotV2::from_state(&original, legacy_params(42));
        assert!(snapshot.verify());

        let bytes = snapshot.try_to_bytes().expect("encode");
        let decoded = StateSnapshotV2::from_bytes(&bytes).expect("decode");
        let mut restored = AccountState::from_snapshot_v2(&decoded);

        assert_eq!(restored.execution_state, original.execution_state);
        assert_eq!(
            serde_json::to_value(&restored.accounts).expect("accounts encode"),
            serde_json::to_value(&original.accounts).expect("accounts encode"),
            "an account changed across the snapshot"
        );
        assert_eq!(restored.calculate_state_root(), want);
    }

    /// Each part of the group on its own moves the root: none of the three may
    /// be dropped with the other two still covering for it.
    #[test]
    fn every_part_of_the_schema19_group_is_needed_for_the_state_root() {
        let mut original = state_with_execution_layer();
        let want = original.calculate_state_root();
        let snapshot = StateSnapshotV2::from_state(&original, legacy_params(42));

        let mut without_execution = snapshot.clone();
        without_execution.execution_state =
            Some(crate::execution::coordinator::state::ExecutionState::default());
        let mut without_frac = snapshot.clone();
        without_frac.account_frac_attos = Some(BTreeMap::new());
        let mut without_programs = snapshot;
        without_programs.account_auth_programs = Some(BTreeMap::new());
        for (name, cut) in [
            ("execution_state", without_execution),
            ("account_frac_attos", without_frac),
            ("account_auth_programs", without_programs),
        ] {
            let mut restored = AccountState::from_snapshot_v2(&cut);
            assert_ne!(
                restored.calculate_state_root(),
                want,
                "dropping {name} did not move the state root"
            );
        }
    }

    /// A row for an address the balance map does not hold must reach the
    /// restored state, so the root check of the caller sees it.
    #[test]
    fn a_row_for_an_unknown_account_is_not_dropped_quietly() {
        let mut original = AccountState::new();
        original.add_balance(&Address::from([1; 32]), 5);
        let want = original.calculate_state_root();
        let mut snapshot = StateSnapshotV2::from_state(&original, legacy_params(1));
        let stranger = Address::from([0x99; 32]);
        snapshot
            .account_auth_programs
            .as_mut()
            .expect("schema 19 carries the map")
            .insert(stranger, [7; 32]);
        let mut restored = AccountState::from_snapshot_v2(&snapshot);
        assert_eq!(
            restored
                .accounts
                .get(&stranger)
                .and_then(|account| account.auth_program_hash),
            Some([7; 32])
        );
        assert_ne!(restored.calculate_state_root(), want);
    }

    #[test]
    fn schema19_digest_binds_the_execution_layer() {
        type Tamper = (&'static str, fn(&mut StateSnapshotV2));
        let tampers: [Tamper; 4] = [
            ("execution_state.base_fee_per_bgu_attos", |s| {
                let state = s.execution_state.as_mut().expect("carried");
                state.base_fee_per_bgu_attos += 1;
            }),
            ("execution_state.namespaces", |s| {
                let state = s.execution_state.as_mut().expect("carried");
                state.namespaces.clear();
            }),
            ("account_frac_attos", |s| {
                let rows = s.account_frac_attos.as_mut().expect("carried");
                rows.insert(Address::from([0x32; 32]), 2);
            }),
            ("account_auth_programs", |s| {
                let rows = s.account_auth_programs.as_mut().expect("carried");
                rows.clear();
            }),
        ];
        let snapshot =
            StateSnapshotV2::from_state(&state_with_execution_layer(), legacy_params(42));
        assert!(snapshot.verify());
        for (name, tamper) in tampers {
            let mut forged = snapshot.clone();
            tamper(&mut forged);
            assert!(!forged.verify(), "the digest does not bind {name}");
        }
    }

    /// The validator loop of the older digest names its fields one by one and
    /// was not extended when these five arrived.
    #[test]
    fn schema19_digest_binds_every_validator_field() {
        type Tamper = (&'static str, fn(&mut crate::core::account::Validator));
        let tampers: [Tamper; 5] = [
            ("last_proposed_block", |v| v.last_proposed_block = Some(9)),
            ("votes_for", |v| v.votes_for += 1),
            ("votes_against", |v| v.votes_against += 1),
            ("restaked_weight", |v| v.restaked_weight += 1),
            ("roles", |v| v.roles.clear()),
        ];
        let member = Address::from([1; 32]);
        let snapshot = StateSnapshotV2::from_state(&restorable_state(), legacy_params(42));
        assert!(snapshot.verify());
        for (name, tamper) in tampers {
            let mut forged = snapshot.clone();
            tamper(forged.validators.get_mut(&member).expect("seated"));
            assert!(!forged.verify(), "the digest does not bind {name}");
        }
    }

    #[test]
    fn schema19_gates_the_execution_layer_digest_without_breaking_legacy_snapshots() {
        let empty = StateSnapshotV2::from_state(&AccountState::new(), legacy_params(1));
        let mut populated = empty.clone();
        populated
            .account_frac_attos
            .as_mut()
            .expect("carried")
            .insert(Address::from([5; 32]), 3);
        populated
            .execution_state
            .as_mut()
            .expect("carried")
            .base_fee_per_bgu_attos = 5;
        assert!(!populated.verify(), "schema 19 digests its own fields");

        let mut legacy_empty = empty;
        legacy_empty.schema_version = 18;
        let mut legacy_populated = populated;
        legacy_populated.schema_version = 18;
        assert_eq!(
            legacy_empty.calculate_digest(),
            legacy_populated.calculate_digest(),
            "an 18 digest stored on disk must stay valid"
        );

        // The digest of an older version does not see the fields, so carrying
        // them is refused outright, even with a digest recomputed for them.
        legacy_empty.reseal_after_manual_edit();
        assert!(legacy_empty.verify());
        legacy_populated.reseal_after_manual_edit();
        assert!(
            !legacy_populated.verify(),
            "contract state nothing binds was accepted under schema 18"
        );
    }

    /// Schema 19 without the group is not an old snapshot, it is a cut one.
    #[test]
    fn schema19_refuses_a_snapshot_that_omits_the_group() {
        let snapshot =
            StateSnapshotV2::from_state(&state_with_execution_layer(), legacy_params(42));
        for key in SCHEMA19_KEYS {
            let blob = as_legacy_blob(&snapshot, &[*key], CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION);
            assert!(
                StateSnapshotV2::from_bytes(&blob).is_err(),
                "a snapshot without {key} was accepted"
            );
        }
    }

    /// A schema-18 file of a chain that never used the group migrates to an
    /// empty one and restores the state root it was written with.
    #[test]
    fn a_schema18_blob_without_execution_state_still_restores_its_root() {
        let mut original = restorable_state();
        let want = original.calculate_state_root();
        let snapshot = StateSnapshotV2::from_state(&original, legacy_params(42));
        let blob = as_legacy_blob(&snapshot, SCHEMA19_KEYS, 18);
        let restored = StateSnapshotV2::from_bytes(&blob).expect("migrates");
        assert_eq!(
            restored.schema_version,
            CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        );
        assert!(restored.verify());
        let mut state = AccountState::from_snapshot_v2(&restored);
        assert_eq!(state.calculate_state_root(), want);
    }

    /// `poa_admitted` is derived and was left empty by a restore, so the
    /// consensus filter of a permissioned chain admitted nobody and refused
    /// the block that would have filled the set.
    #[test]
    fn a_restored_permissioned_domain_keeps_its_live_admissions() {
        let admin = Address::from([0xAD; 32]);
        let live = Address::from([0xA1; 32]);
        let lapsed = Address::from([0xA2; 32]);
        let mut original = AccountState::new();
        original.poa_onboarding.add_admin(0, admin);
        for (member, horizon) in [(live, 1_000), (lapsed, 10)] {
            original
                .poa_onboarding
                .submit_application(0, member, [0x01; 32], 0)
                .expect("an application");
            original
                .poa_onboarding
                .approve(0, admin, member, 0, horizon)
                .expect("an approval");
        }
        original.refresh_poa_admissions(50);
        assert_eq!(
            original.poa_admitted_addresses(0),
            std::collections::BTreeSet::from([live])
        );

        let snapshot = StateSnapshotV2::from_state(&original, legacy_params(50));
        let restored = AccountState::from_snapshot_v2(&snapshot);
        assert!(restored.poa_is_permissioned(0));
        assert_eq!(restored.poa_admitted, original.poa_admitted);
    }

    #[test]
    fn schema10_gates_the_settlement_digest_without_breaking_legacy_snapshots() {
        let state = AccountState::new();
        let mut s10_empty = StateSnapshotV2::from_state(&state, legacy_params(1));
        s10_empty.snapshot_hash = hex::encode(s10_empty.calculate_digest());

        let mut registries = crate::settlement::SettlementRegistries::new();
        registries.on_block_end(7);
        let mut s10_changed = s10_empty.clone();
        s10_changed.settlement = Some(registries);
        assert!(
            !s10_changed.verify(),
            "schema 10 digest must commit the settlement registries"
        );

        let mut s9_a = s10_empty;
        s9_a.schema_version = 9;
        let digest_a = s9_a.calculate_digest();
        let mut s9_b = s10_changed;
        s9_b.schema_version = 9;
        assert_eq!(
            digest_a,
            s9_b.calculate_digest(),
            "pre-schema-10 snapshots must ignore the settlement registries so stored digests remain valid"
        );
    }
}
