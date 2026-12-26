//! A key-value space in a folder: one file a key, named by the key.
//!
//! A value is written beside its place, flushed to the disk and moved there,
//! so a phone that dies in the middle keeps the old value or has the new
//! one. A half-written file is removed when the folder is opened. The names
//! are kept in memory; the values are read when they are asked for.

use bud_core::party::store::PartyKv;
use bud_core::party::PartyError;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The extension of a value not yet in its place.
const UNFINISHED: &str = "new";

/// The longest key: its name must fit in a file name.
const MAX_KEY: usize = 120;

/// The folder.
///
/// Convenience: the store `mobile/ffi/src/party.rs` opens.
#[derive(Debug)]
pub struct FileKv {
    dir: PathBuf,
    names: BTreeSet<Vec<u8>>,
}

fn refused(_: std::io::Error) -> PartyError {
    PartyError::Store("the folder refuses")
}

/// Flush a folder's names, where the system has such a thing.
fn settle(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

impl FileKv {
    /// The space in `dir`, which is made if it is not there. Files that are
    /// not of this store are left alone.
    ///
    /// # Errors
    ///
    /// A folder that cannot be made or read.
    pub fn open(dir: PathBuf) -> std::io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            let named = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .and_then(|n| hex::decode(n).ok());
            let Some(key) = named else { continue };
            match path.extension().and_then(std::ffi::OsStr::to_str) {
                None => {
                    names.insert(key);
                }
                Some(UNFINISHED) => fs::remove_file(path)?,
                Some(_) => {}
            }
        }
        Ok(Self { dir, names })
    }

    fn path(&self, key: &[u8]) -> PathBuf {
        self.dir.join(hex::encode(key))
    }
}

impl PartyKv for FileKv {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        if !self.names.contains(key) {
            return None;
        }
        fs::read(self.path(key)).ok()
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), PartyError> {
        if key.is_empty() || key.len() > MAX_KEY {
            return Err(PartyError::Store("a key out of bounds"));
        }
        let to = self.path(key);
        let beside = to.with_extension(UNFINISHED);
        let mut file = File::create(&beside).map_err(refused)?;
        file.write_all(value).map_err(refused)?;
        file.sync_all().map_err(refused)?;
        drop(file);
        fs::rename(&beside, &to).map_err(refused)?;
        settle(&self.dir);
        self.names.insert(key.to_vec());
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), PartyError> {
        if self.names.contains(key) {
            fs::remove_file(self.path(key)).map_err(refused)?;
            settle(&self.dir);
            self.names.remove(key);
        }
        Ok(())
    }

    fn keys(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.names
            .range(prefix.to_vec()..)
            .take_while(|k| k.starts_with(prefix))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_phone_that_restarts_finds_what_it_put() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("party");
        let mut kv = FileKv::open(at.clone()).unwrap();
        kv.put(b"a:1", b"one").unwrap();
        kv.put(b"a:2", b"two").unwrap();
        kv.put(b"b:1", &[7; 100_000]).unwrap();
        kv.put(b"a:1", b"uno").unwrap();
        kv.delete(b"a:2").unwrap();
        kv.delete(b"a:2").unwrap();
        assert!(kv.put(&[1; MAX_KEY + 1], b"").is_err());
        drop(kv);
        // Died while writing.
        let half = at.join(format!("{}.{UNFINISHED}", hex::encode(b"a:3")));
        fs::write(&half, b"thr").unwrap();
        fs::write(at.join("notes.txt"), b"not ours").unwrap();
        let kv = FileKv::open(at.clone()).unwrap();
        assert_eq!(kv.keys(b"a:"), vec![b"a:1".to_vec()]);
        assert_eq!(kv.get(b"a:1").unwrap(), b"uno");
        assert_eq!(kv.get(b"b:1").unwrap().len(), 100_000);
        assert_eq!(kv.get(b"a:3"), None);
        assert!(!half.exists());
        assert!(at.join("notes.txt").exists());
    }
}
