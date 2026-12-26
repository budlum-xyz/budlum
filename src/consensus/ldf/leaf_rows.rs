//! The stored leaf rows of lane keys.
//!
//! A production lane tree has 2^20 one-time keys, and a process that signs
//! needs every leaf of it for the Merkle paths. Deriving them hashes for
//! minutes on every core of a validator host, so a node that did it at each
//! start was off the network for that long after every restart. The leaves are
//! public data: they are derived once, kept in one file beside the key file,
//! and read back on the next start.
//!
//! A stored row is not trusted. It must fold to the root of the key it is read
//! for and the seed must derive the first leaf it may still sign with; a
//! missing or damaged file is derived again and replaced.

use std::ops::Range;
use std::path::{Path, PathBuf};

use budlum_budl::lms::{LmotsType, LmsHeight, LmsPublicKey, LmsSigner};

use super::sig::{budl_leaves, budl_param, BudlRow, LaneKey, LaneSigner};

/// The leaves of one tree below which a derivation stays on one thread.
const PARALLEL_FROM: u32 = 1_024;

/// The longest lane key a stored row names.
const MAX_KEY_BYTES: usize = 128;

type LeafRow = Vec<[u8; 32]>;

/// Where the lane signers of one key file take their leaf rows from.
#[derive(Debug, Clone, Default)]
pub struct LeafRowCache {
    /// The key file the rows are kept beside; `None` derives every row.
    key_file: Option<PathBuf>,
    /// Derive on one core: the choice of a running node, whose other cores
    /// verify blocks.
    one_core: bool,
}

impl LeafRowCache {
    /// The rows kept beside `key_file`, derived on every core when missing.
    #[must_use]
    pub fn beside(key_file: &Path) -> Self {
        Self {
            key_file: Some(key_file.to_path_buf()),
            one_core: false,
        }
    }

    /// The same rows, derived on one core when missing.
    #[must_use]
    pub(crate) fn on_one_core(self) -> Self {
        Self {
            one_core: true,
            ..self
        }
    }

    /// The signer of the lane A key that `seed` gives on `row` for the era
    /// starting at slot `era_start`, resuming above leaf `spent_through`.
    ///
    /// # Errors
    ///
    /// An era whose leaves are all spent, or a key generation error, as text.
    pub(crate) fn lane_a(
        &self,
        row: BudlRow,
        seed: &[u8; 32],
        window: u64,
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<LaneSigner, String> {
        let param = budl_param(seed);
        self.budl(row, seed, param, (window, era_start), None, spent_through)
    }

    /// The work-lane standby signer of `seed` under the member's `param`, at
    /// one slot per block, for the era from slot `era_start`.
    ///
    /// # Errors
    ///
    /// As [`Self::lane_a`].
    pub(super) fn standby(
        &self,
        row: BudlRow,
        seed: &[u8; 32],
        param: [u8; 16],
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<LaneSigner, String> {
        self.budl(row, seed, param, (1, era_start), None, spent_through)
    }

    /// The signer of the registered lane A `key` from `seed`, resuming above
    /// leaf `spent_through`.
    ///
    /// # Errors
    ///
    /// A key that is not lane A, a seed that does not derive it, or an era
    /// whose leaves are all spent, as text.
    pub fn signer(
        &self,
        key: &LaneKey,
        seed: &[u8; 32],
        spent_through: Option<u32>,
    ) -> Result<LaneSigner, String> {
        self.signer_under(key, seed, budl_param(seed), spent_through)
    }

    /// [`Self::signer`] for a seed whose keys carry the signer parameter
    /// `own`.
    pub(super) fn signer_under(
        &self,
        key: &LaneKey,
        seed: &[u8; 32],
        own: [u8; 16],
        spent_through: Option<u32>,
    ) -> Result<LaneSigner, String> {
        let LaneKey::Budl {
            row,
            param,
            window,
            era_start,
            ..
        } = key
        else {
            return Err("not a lane A key".into());
        };
        // Asked before the tree is: another seed would hash for minutes to be
        // refused.
        if own == *param {
            let signer = self.budl(
                *row,
                seed,
                own,
                (*window, *era_start),
                Some(key),
                spent_through,
            )?;
            if signer.key() == *key {
                return Ok(signer);
            }
        }
        Err("the lane seed does not derive the registered lane A key".into())
    }

    fn budl(
        &self,
        row: BudlRow,
        seed: &[u8; 32],
        param: [u8; 16],
        (window, era_start): (u64, u64),
        registered: Option<&LaneKey>,
        spent_through: Option<u32>,
    ) -> Result<LaneSigner, String> {
        if spent_through.is_some_and(|leaf| u64::from(leaf) + 1 >= row.leaves()) {
            return Err("every leaf of the lane key's era is spent".into());
        }
        let name = budl_name(row, &param, window, era_start);
        let stored = self.read(&name, row.leaves()).filter(|(key, _)| {
            registered.is_none_or(|registered| registered == key)
                && matches!(key, LaneKey::Budl { row: r, window: w, era_start: e, .. }
                    if (*r, *w, *e) == (row, window, era_start))
        });
        if let Some((key, leaves)) = stored {
            match LaneSigner::lane_a_from_row(&key, *seed, leaves, spent_through) {
                Ok(signer) => return Ok(signer),
                Err(e) => tracing::warn!("The stored leaf row {name} is derived again: {e}"),
            }
        }
        let leaves = u32::try_from(row.leaves()).map_err(|e| e.to_string())?;
        let derived = self.derive(&name, leaves, |range| {
            budl_leaves(row, *seed, param, window, era_start, range)
        })?;
        let signer = LaneSigner::lane_a_from_derived(
            row,
            *seed,
            param,
            (window, era_start),
            derived,
            spent_through,
        )?;
        self.keep(&signer);
        Ok(signer)
    }

    /// The signer of the lane B key that `seed` and `identifier` give, for the
    /// era starting at slot `era_start`, resuming above leaf `spent_through`.
    ///
    /// # Errors
    ///
    /// A derivation thread that stopped, as text.
    pub fn lms(
        &self,
        height: LmsHeight,
        seed: &[u8; 32],
        identifier: [u8; 16],
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<LaneSigner, String> {
        let floor = spent_through.map_or(0, |leaf| leaf.saturating_add(1));
        let ots = LmotsType::W8;
        let name = lms_name(height, &identifier, era_start);
        let stored =
            self.read(&name, u64::from(height.leaves()))
                .and_then(|(key, leaves)| match key {
                    LaneKey::Lms {
                        public_key,
                        era_start: era,
                    } if era == era_start => LmsPublicKey::from_bytes(&public_key)
                        .ok()
                        .filter(|pk| {
                            (pk.height, pk.ots, pk.identifier) == (height, ots, identifier)
                        })
                        .and_then(|pk| LmsSigner::from_leaf_row(&pk, *seed, floor, &leaves)),
                    _ => None,
                });
        if let Some(signer) = stored {
            return Ok(LaneSigner::from_lms(signer, era_start));
        }
        let leaves = self.derive(&name, height.leaves(), |range| {
            Ok(LmsSigner::derive_leaves(
                ots,
                height,
                seed,
                &identifier,
                range,
            ))
        })?;
        let signer = LmsSigner::from_derived_leaves(ots, height, *seed, identifier, floor, &leaves)
            .ok_or("a derived leaf row is short")?;
        let signer = LaneSigner::from_lms(signer, era_start);
        self.keep(&signer);
        Ok(signer)
    }

    /// Derive the `leaves` leaves of the row `name`, in one part a thread.
    fn derive(
        &self,
        name: &str,
        leaves: u32,
        part: impl Fn(Range<u32>) -> Result<LeafRow, String> + Sync,
    ) -> Result<LeafRow, String> {
        let threads = if self.one_core || leaves < PARALLEL_FROM {
            1
        } else {
            std::thread::available_parallelism()
                .ok()
                .and_then(|cores| u32::try_from(cores.get()).ok())
                .unwrap_or(1)
        };
        if leaves >= PARALLEL_FROM {
            tracing::info!(
                "Deriving the {leaves} leaves of lane key {name} on {threads} threads; they are read from a file next time"
            );
        }
        if threads == 1 {
            return part(0..leaves);
        }
        let step = leaves.div_ceil(threads).max(1);
        let part = &part;
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|index| {
                    let from = index.saturating_mul(step).min(leaves);
                    let to = from.saturating_add(step).min(leaves);
                    scope.spawn(move || part(from..to))
                })
                .collect();
            let mut row = LeafRow::new();
            for handle in handles {
                let leaves = handle
                    .join()
                    .unwrap_or_else(|_| Err("a leaf derivation thread stopped".into()))?;
                row.extend(leaves);
            }
            Ok(row)
        })
    }

    /// Store the leaf row of `signer`.
    ///
    /// # Errors
    ///
    /// A file that cannot be written.
    pub fn store(&self, signer: &LaneSigner) -> Result<(), String> {
        let key = signer.key();
        let name = match &key {
            LaneKey::Budl {
                row,
                param,
                window,
                era_start,
                ..
            } => budl_name(*row, param, *window, *era_start),
            LaneKey::Lms {
                public_key,
                era_start,
            } => {
                let pk = LmsPublicKey::from_bytes(public_key)
                    .map_err(|e| format!("LMS public key: {e:?}"))?;
                lms_name(pk.height, &pk.identifier, *era_start)
            }
        };
        let Some(path) = self.path(&name) else {
            return Ok(());
        };
        let key = key.to_bytes();
        let length = u32::try_from(key.len()).map_err(|e| e.to_string())?;
        let leaves = signer.leaf_row();
        let mut bytes = Vec::with_capacity(4 + key.len() + leaves.len() * 32);
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&key);
        for leaf in leaves {
            bytes.extend_from_slice(leaf);
        }
        crate::crypto::key_file::write_atomic_owner_only(&path, &bytes)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// [`Self::store`] for a signer that works without the file: a key kept on
    /// a read-only mount costs its next start the derivation, not this one.
    fn keep(&self, signer: &LaneSigner) {
        if let Err(e) = self.store(signer) {
            tracing::warn!("The leaf row is derived again on the next start: {e}");
        }
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        let mut path = self.key_file.as_ref()?.as_os_str().to_owned();
        path.push(format!(".{name}.leaves"));
        Some(PathBuf::from(path))
    }

    /// The key and the `leaves` leaves stored as `name`.
    fn read(&self, name: &str, leaves: u64) -> Option<(LaneKey, LeafRow)> {
        let path = self.path(name)?;
        let most = leaves.checked_mul(32)? + 4 + MAX_KEY_BYTES as u64;
        if std::fs::metadata(&path).ok()?.len() > most {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        let (length, rest) = bytes.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_le_bytes(*length)).ok()?;
        let (key, row) = rest.split_at_checked(length)?;
        let key = LaneKey::from_bytes(key).ok()?;
        let (row, tail) = row.as_chunks::<32>();
        (tail.is_empty() && row.len() as u64 == leaves).then(|| (key, row.to_vec()))
    }
}

/// The name of a lane A row: the signer, the tree shape and the era.
fn budl_name(row: BudlRow, param: &[u8; 16], window: u64, era_start: u64) -> String {
    format!(
        "{}.{}.{window}.{era_start}",
        hex::encode(param),
        format!("{row:?}").to_ascii_lowercase(),
    )
}

/// The name of a lane B row.
fn lms_name(height: LmsHeight, identifier: &[u8; 16], era_start: u64) -> String {
    format!(
        "{}.lms-h{}.{era_start}",
        hex::encode(identifier),
        height.height()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: BudlRow = BudlRow::TestFastW8;

    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .expect("lists")
            .map(|entry| entry.expect("an entry").path())
            .collect();
        files.sort();
        files
    }

    /// The second process reads the row the first one stored, and signs the
    /// same bytes; a damaged file, a row of another key and a foreign seed
    /// never give a signer of another key.
    #[test]
    fn a_stored_leaf_row_gives_the_registered_signer() {
        let dir = tempfile::tempdir().expect("temp dir");
        let rows = LeafRowCache::beside(&dir.path().join("validator.key"));
        let seed = [4u8; 32];
        let mut derived = LaneSigner::lane_a_from_chain(ROW, seed, 1, 0, None).expect("derives");
        let key = derived.key();
        let mut first = rows.lane_a(ROW, &seed, 1, 0, None).expect("derives");
        assert_eq!(files(dir.path()).len(), 1);
        let file = files(dir.path()).remove(0);
        let stored = std::fs::read(&file).expect("reads");
        let mut second = rows.signer(&key, &seed, None).expect("reads the row");
        let expected = derived.sign(2, b"m").expect("signs");
        assert_eq!(first.sign(2, b"m").expect("signs"), expected);
        assert_eq!(second.sign(2, b"m").expect("signs"), expected);

        // One bent leaf, a short file, and a row that names another key.
        let other = LaneSigner::lane_a_from_chain(ROW, [9; 32], 1, 0, None).expect("derives");
        let elsewhere = LeafRowCache::beside(&dir.path().join("other.key"));
        elsewhere.store(&other).expect("stores");
        let foreign = files(dir.path()).remove(0);
        let mut bent = stored.clone();
        *bent.last_mut().expect("a byte") ^= 1;
        for damaged in [
            bent,
            stored[..stored.len() - 1].to_vec(),
            Vec::new(),
            std::fs::read(&foreign).expect("reads"),
        ] {
            std::fs::write(&file, damaged).expect("writes");
            assert_eq!(rows.signer(&key, &seed, None).expect("derives").key(), key);
            assert_eq!(
                std::fs::read(&file).expect("reads"),
                stored,
                "the file is replaced"
            );
        }
        assert!(rows.signer(&key, &[5; 32], None).is_err());
        assert!(rows.signer(&other.key(), &seed, None).is_err());
    }

    /// The row that is read is the one of the era asked for, and the leaves
    /// the caller names as spent stay spent.
    #[test]
    fn a_stored_row_belongs_to_its_era_and_keeps_its_spent_leaves() {
        let dir = tempfile::tempdir().expect("temp dir");
        let rows = LeafRowCache::beside(&dir.path().join("validator.key"));
        let seed = [4u8; 32];
        let first = rows.lane_a(ROW, &seed, 1, 0, None).expect("derives").key();
        let next = rows
            .lane_a(ROW, &seed, 1, first.era_end(), None)
            .expect("derives")
            .key();
        assert_ne!(first, next);
        assert_eq!(files(dir.path()).len(), 2);
        let mut resumed = rows.signer(&first, &seed, Some(5)).expect("reads");
        assert!(resumed.sign(2, b"m").is_err(), "leaf 5 is spent");
        assert!(resumed.sign(3, b"m").is_ok());
        let last = u32::try_from(ROW.leaves() - 1).expect("fits");
        assert!(rows.signer(&first, &seed, Some(last)).is_err());
    }

    /// A tree wide enough to be split gives the key of the whole derivation,
    /// on every core and on one.
    #[test]
    fn a_tree_derived_on_every_core_is_the_tree_derived_on_one() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (seed, identifier) = ([4u8; 32], [6u8; 16]);
        let h = LmsHeight::H10;
        let whole = LaneSigner::lms_in_era(h, seed, identifier, 0, None).key();
        let rows = LeafRowCache::beside(&dir.path().join("work.key"));
        let one = LeafRowCache::default().on_one_core();
        for rows in [&one, &rows, &rows] {
            let signer = rows.lms(h, &seed, identifier, 0, Some(7)).expect("derives");
            assert_eq!(signer.key(), whole);
            assert_eq!(signer.next_leaf(), Some(8));
        }
        assert_eq!(files(dir.path()).len(), 1, "only a named key file has rows");
        // Another seed under the same identifier is another key.
        let other = rows.lms(h, &[5; 32], identifier, 0, None).expect("derives");
        assert_ne!(other.key(), whole);
    }

    /// A key file on a read-only mount still signs.
    #[test]
    fn a_row_that_cannot_be_stored_still_signs() {
        let dir = tempfile::tempdir().expect("temp dir");
        let rows = LeafRowCache::beside(&dir.path().join("no-such-dir").join("validator.key"));
        let mut signer = rows.lane_a(ROW, &[4; 32], 1, 0, None).expect("derives");
        assert!(signer.sign(1, b"m").is_ok());
        assert!(rows.store(&signer).is_err());
    }
}
