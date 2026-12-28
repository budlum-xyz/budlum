//! Verified segments a gateway keeps on its disk, so a film played twice is
//! collected from its holders once.
//!
//! A segment is named by its object's commitment and its place, and is put
//! in only after it was held to that commitment. The digest of what was
//! written stays in memory, so a file changed on the disk is not served; a
//! restart begins with an empty cache. The cache is this gateway's own and
//! no part of the chain's state.

use crate::bud::registry::ObjectKey;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The budget of a gateway that names none: 16 GiB.
pub const DEFAULT_VIEW_CACHE_BYTES: u64 = 16 << 30;

/// The extension of the cache's files; nothing else is touched.
const EXTENSION: &str = "budseg";

type SegmentKey = (ObjectKey, u64);

struct Kept {
    digest: [u8; 32],
    len: u64,
    used: u64,
}

/// A budgeted directory of verified segments, the least recently used
/// leaving first.
pub struct ViewCache {
    dir: PathBuf,
    max_bytes: u64,
    held: u64,
    clock: u64,
    kept: BTreeMap<SegmentKey, Kept>,
    by_use: BTreeMap<u64, SegmentKey>,
}

impl ViewCache {
    /// A cache of at most `max_bytes` in `dir`; 0 keeps nothing. Segments an
    /// earlier process left there are removed: their digests went with it.
    #[must_use]
    pub fn open(dir: PathBuf, max_bytes: u64) -> Self {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.extension().and_then(std::ffi::OsStr::to_str) == Some(EXTENSION) {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        Self {
            dir,
            max_bytes,
            held: 0,
            clock: 0,
            kept: BTreeMap::new(),
            by_use: BTreeMap::new(),
        }
    }

    /// The bytes it holds.
    #[must_use]
    pub const fn held_bytes(&self) -> u64 {
        self.held
    }

    fn path(&self, key: &SegmentKey) -> PathBuf {
        self.dir
            .join(format!("{}-{}.{EXTENSION}", hex::encode(key.0), key.1))
    }

    /// Segment `index` of `object`, if it is held and is still what was put
    /// in.
    pub fn get(&mut self, object: &ObjectKey, index: u64) -> Option<Vec<u8>> {
        let key = (*object, index);
        let path = self.path(&key);
        let kept = self.kept.get_mut(&key)?;
        let bytes = std::fs::read(path).ok().filter(|b| {
            b.len() as u64 == kept.len && Sha256::digest(b).as_slice() == kept.digest.as_slice()
        });
        if bytes.is_none() {
            self.drop_segment(&key);
            return None;
        }
        self.clock += 1;
        self.by_use.remove(&kept.used);
        kept.used = self.clock;
        self.by_use.insert(self.clock, key);
        bytes
    }

    /// Keep a verified segment. A disk that refuses it costs only the next
    /// reader's time.
    pub fn put(&mut self, object: &ObjectKey, index: u64, bytes: &[u8]) {
        let key = (*object, index);
        let len = bytes.len() as u64;
        if len > self.max_bytes || self.kept.contains_key(&key) {
            return;
        }
        while self.held.saturating_add(len) > self.max_bytes {
            let Some(oldest) = self.by_use.first_key_value().map(|(_, k)| *k) else {
                return;
            };
            self.drop_segment(&oldest);
        }
        let path = self.path(&key);
        let written =
            std::fs::create_dir_all(&self.dir).and_then(|()| std::fs::write(&path, bytes));
        if written.is_err() {
            let _ = std::fs::remove_file(path);
            return;
        }
        self.clock += 1;
        self.held += len;
        self.by_use.insert(self.clock, key);
        self.kept.insert(
            key,
            Kept {
                digest: Sha256::digest(bytes).into(),
                len,
                used: self.clock,
            },
        );
    }

    fn drop_segment(&mut self, key: &SegmentKey) {
        if let Some(kept) = self.kept.remove(key) {
            self.by_use.remove(&kept.used);
            self.held = self.held.saturating_sub(kept.len);
            let _ = std::fs::remove_file(self.path(key));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_view_cache_keeps_its_budget_and_drops_the_least_used() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = ViewCache::open(dir.path().join("view"), 25);
        for i in 0..2 {
            cache.put(&[1; 32], i, &[i as u8; 10]);
        }
        assert_eq!(cache.get(&[1; 32], 0), Some(vec![0; 10]));
        cache.put(&[1; 32], 2, &[2; 10]);
        assert_eq!(cache.held_bytes(), 20);
        assert_eq!(cache.get(&[1; 32], 1), None, "the least used left");
        assert!(cache.get(&[1; 32], 0).is_some());
        assert!(cache.get(&[1; 32], 2).is_some());
        cache.put(&[2; 32], 0, &[9; 26]);
        assert_eq!(cache.get(&[2; 32], 0), None, "longer than the budget");
        assert_eq!(
            std::fs::read_dir(dir.path().join("view")).unwrap().count(),
            2
        );
    }

    #[test]
    fn a_cached_segment_changed_on_the_disk_is_not_served() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("mine.txt"), b"not a segment").unwrap();
        let mut cache = ViewCache::open(dir.path().to_path_buf(), 100);
        cache.put(&[1; 32], 0, b"verified");
        std::fs::write(cache.path(&([1; 32], 0)), b"verifies").unwrap();
        assert_eq!(cache.get(&[1; 32], 0), None);
        assert_eq!(cache.held_bytes(), 0);
        cache.put(&[1; 32], 0, b"verified");
        // The next process starts empty and leaves other files alone.
        let mut next = ViewCache::open(dir.path().to_path_buf(), 100);
        assert_eq!(next.get(&[1; 32], 0), None);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
