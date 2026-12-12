//! The roots that hold shipped Rust code, kept in one list.
//!
//! Gates used to carry their own copies, and three of them still scanned
//! `bud/src`, a directory removed with the duplicate storage implementation. A
//! walk skips a root that is not there without a word, so a stale entry turned
//! the gate off for that tree while it kept reporting OK. Every root named
//! here must be a directory of the repository; the test below holds that.

/// Shipped Rust code: the node, the standalone crates and `budzero`.
pub const SHIPPED_RUST: &[&str] = &["src", "crates", "budzero"];

#[cfg(test)]
mod tests {
    use super::SHIPPED_RUST;

    #[test]
    fn every_shipped_root_is_a_directory_of_the_repository() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for root in SHIPPED_RUST {
            assert!(
                repo.join(root).is_dir(),
                "scan root `{root}` is not a directory of the repository"
            );
        }
    }

    /// The removed top-level tree must not come back as a scan root: a root
    /// that does not exist is a gate that does not look.
    #[test]
    fn the_removed_bud_tree_is_not_a_root() {
        assert!(!SHIPPED_RUST.iter().any(|r| r.starts_with("bud/")));
    }
}
