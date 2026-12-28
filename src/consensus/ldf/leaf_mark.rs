//! The next leaf a one-time key may sign, kept beside its key file.
//!
//! The chain knows the leaves of the signatures its blocks carried, and a
//! node resumes above them. That is not enough for a node whose database is
//! older than its last signature, one restored from a backup for instance: it
//! follows an older chain for a while and would sign a height again that it
//! signed before the restore. Two seals at one height are a double sign, so
//! the node writes the leaf down before it signs with it, and never signs
//! below what is written.

use std::path::{Path, PathBuf};

use super::work_key::SigningLock;

/// The mark of one key file, `<key file>.next_leaf`, and the lock that keeps a
/// second process on this machine from signing with the same file.
#[derive(Debug)]
pub struct LeafMark {
    path: PathBuf,
    next: u64,
    _lock: SigningLock,
}

impl LeafMark {
    /// Open the mark of `key_file` and lock the file for this process. A key
    /// without a mark has not signed on this machine.
    ///
    /// # Errors
    ///
    /// Another process signs with the file, or the mark does not read.
    pub fn beside(key_file: &Path) -> Result<Self, String> {
        let lock = SigningLock::take(key_file)?;
        let mut name = key_file.as_os_str().to_owned();
        name.push(".next_leaf");
        let path = PathBuf::from(name);
        let next = match std::fs::read_to_string(&path) {
            Ok(text) => text
                .trim()
                .parse()
                .map_err(|e| format!("{} holds no leaf number: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        Ok(Self {
            path,
            next,
            _lock: lock,
        })
    }

    /// The lowest leaf that has not signed.
    #[must_use]
    pub const fn next(&self) -> u64 {
        self.next
    }

    /// Write down that every leaf below `next` is spent. The caller signs
    /// after that: a crash in between loses a leaf and reuses none.
    ///
    /// # Errors
    ///
    /// `next` is below the mark or the mark cannot be written: the caller must
    /// not sign.
    pub fn raise(&mut self, next: u64) -> Result<(), String> {
        if next < self.next {
            return Err(format!(
                "leaf {next} is below the mark of this key, {}",
                self.next
            ));
        }
        crate::crypto::key_file::write_durable_owner_only(
            &self.path,
            format!("{next}\n").as_bytes(),
        )
        .map_err(|e| format!("cannot write {}: {e}", self.path.display()))?;
        self.next = next;
        Ok(())
    }

    /// Spend `leaf`, which must not have signed before.
    ///
    /// # Errors
    ///
    /// The leaf is below the mark, or as [`Self::raise`].
    pub(crate) fn spend(&mut self, leaf: u64) -> Result<(), String> {
        if leaf < self.next {
            return Err(format!(
                "leaf {leaf} may have signed before: this key signs from leaf {}",
                self.next
            ));
        }
        self.raise(leaf.saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leaf_is_written_down_before_it_signs_and_never_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("validator.key");
        let mut mark = LeafMark::beside(&key).unwrap();
        assert_eq!(mark.next(), 0);
        mark.spend(6).unwrap();
        assert!(mark.spend(6).unwrap_err().contains("signs from leaf 7"));
        assert!(mark.raise(6).is_err());
        assert!(
            LeafMark::beside(&key).unwrap_err().contains("cannot lock"),
            "one process signs with a key file"
        );
        drop(mark);
        let mut again = LeafMark::beside(&key).unwrap();
        assert_eq!(again.next(), 7);
        assert!(again.spend(5).is_err());
        again.spend(7).unwrap();
        drop(again);
        std::fs::write(dir.path().join("validator.key.next_leaf"), "seven").unwrap();
        assert!(LeafMark::beside(&key).is_err(), "a damaged mark is no zero");
    }
}
