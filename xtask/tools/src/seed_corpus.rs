//! The `BudZero` ZKVM fuzz seed corpus generator.
//!
//! Replaces `scripts/generate_zkvm_seed_corpus.sh`.
//!
//! # The silent failure of the shell version
//!
//! The script wrote the seeds with `printf "\x01\x01..."`. `printf`'s
//! interpretation of an escape sequence **varies by shell and by build**:
//! bash's builtin `printf` understands `\x`, `/usr/bin/printf` (coreutils)
//! understands `\x`, but dash's builtin does not and writes the string
//! literally. So the same script produced an 8-byte binary file under `bash`
//! and a 32-byte text file under `sh`, and **both succeeded silently**.
//!
//! In Rust a seed is a `&[u8]` constant; there is no escape sequence to
//! interpret.
//!
//! The script's last line also counted with `ls -1 "$OUT_DIR"/*.bud | wc -l`;
//! when the directory was empty the glob did not expand, so it printed
//! `ls: no such file` and counted **1**. Here the count comes from the files
//! that were actually written.

use std::path::{Path, PathBuf};

/// One seed: the file name and its exact binary content.
struct Seed {
    name: &'static str,
    what: &'static str,
    bytes: &'static [u8],
}

/// Five seeds. The opcode values must match `bud-isa`; if an opcode
/// changes the seed here goes stale but does not break fuzzing (the fuzzer feeds
/// invalid programs too), so this is a convenience, not a gate.
const SEEDS: &[Seed] = &[
    Seed {
        name: "01_simple_add.bud",
        what: "Add (0x01) + Halt (0x00)",
        bytes: &[0x01, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00],
    },
    Seed {
        name: "02_branch_loop.bud",
        what: "a branch loop with Jmp (0x10)",
        bytes: &[
            0x10, 0x01, 0x02, 0x03, 0x05, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ],
    },
    Seed {
        name: "03_verify_merkle_0x1E.bud",
        what: "VerifyMerkle (0x1E) path verification",
        bytes: &[0x1e, 0x01, 0x02, 0x03, 0x00, 0x01, 0x00, 0x00],
    },
    Seed {
        name: "04_poseidon_hash.bud",
        what: "a Poseidon (0x19) hash round",
        bytes: &[0x19, 0x01, 0x02, 0x03, 0x0a, 0x00, 0x00, 0x00],
    },
    Seed {
        name: "05_memory_ops.bud",
        what: "SRead (0x1B) + SWrite (0x1C)",
        bytes: &[0x1b, 0x01, 0x02, 0x00, 0x1c, 0x01, 0x02, 0x00],
    },
];

/// Write the seeds into `out_dir`.
///
/// # Errors
///
/// If the directory cannot be created or a file cannot be written.
pub fn generate(out_dir: &Path) -> Result<String, String> {
    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("{} could not be created: {e}", out_dir.display()))?;

    let mut written: Vec<String> = Vec::with_capacity(SEEDS.len());
    let mut total_bytes = 0usize;
    for seed in SEEDS {
        let path = out_dir.join(seed.name);
        std::fs::write(&path, seed.bytes)
            .map_err(|e| format!("{} could not be written: {e}", path.display()))?;

        // Read back after writing. This is not pedantry: the failure of the shell
        // version was exactly "it thought it wrote, it wrote something else" and nobody
        // looked.
        let back = std::fs::read(&path)
            .map_err(|e| format!("{} could not be read: {e}", path.display()))?;
        if back != seed.bytes {
            return Err(format!(
                "{}: {} bytes written, {} bytes read back",
                path.display(),
                seed.bytes.len(),
                back.len()
            ));
        }
        total_bytes += seed.bytes.len();
        written.push(format!("  [+] {} ({})", path.display(), seed.what));
    }

    Ok(format!(
        "BudZero ZKVM seed corpus: {} files, {} bytes -> {}\n{}",
        written.len(),
        total_bytes,
        out_dir.display(),
        written.join("\n")
    ))
}

/// The default output directory: `<root>/fuzz/corpus/zkvm`.
#[must_use]
pub fn default_out_dir(root: &Path) -> PathBuf {
    root.join("fuzz").join("corpus").join("zkvm")
}

/// The canary: it proves the generator really writes binary.
///
/// The bug in the shell version was writing text instead of binary, and that
/// was invisible from the outside. Here it is verified that the seeds are
/// binary (not printable ASCII) and that reading them back gives a
/// byte-for-byte equal result.
///
/// # Errors
///
/// If generation fails, or if a written seed looks like text.
pub fn self_test() -> Result<String, String> {
    let tmp = std::env::temp_dir().join(format!("budlum-seed-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    generate(&tmp)?;

    for seed in SEEDS {
        let path = tmp.join(seed.name);
        let bytes =
            std::fs::read(&path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
        if bytes != seed.bytes {
            return Err(format!("{}: the read-back is not equal", seed.name));
        }
        // In the case where the shell wrote `\x01` literally the file would be
        // entirely printable ASCII. We expect at least one control byte.
        if !bytes.iter().any(|b| *b < 0x20) {
            return Err(format!(
                "{}: there is no control byte at all, this is a text file; \
                 the `printf \\x` failure of the shell version may be back",
                seed.name
            ));
        }
    }

    let count = std::fs::read_dir(&tmp)
        .map_err(|e| format!("{} could not be listed: {e}", tmp.display()))?
        .count();
    let _ = std::fs::remove_dir_all(&tmp);

    if count != SEEDS.len() {
        return Err(format!(
            "{} seeds were expected, {count} found",
            SEEDS.len()
        ));
    }
    Ok(format!(
        "seed corpus canary OK: {count} files were written as binary and read back"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_opcodes_match_the_instruction_set() {
        let first = |name: &str| {
            SEEDS
                .iter()
                .find(|s| s.name.contains(name))
                .map(|s| s.bytes[0])
        };
        assert_eq!(first("branch"), Some(0x10));
        assert_eq!(first("poseidon"), Some(0x19));
        assert_eq!(first("memory"), Some(0x1b));
        assert_eq!(first("merkle"), Some(0x1e));
    }

    #[test]
    fn every_seed_is_binary_not_text() {
        for seed in SEEDS {
            assert!(
                seed.bytes.iter().any(|b| *b < 0x20),
                "{} is printable ASCII; the shell printf failure",
                seed.name
            );
        }
    }

    #[test]
    fn seed_names_are_unique() {
        let mut names: Vec<&str> = SEEDS.iter().map(|s| s.name).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len(), "seed names must be unique");
    }

    #[test]
    fn generate_writes_exactly_the_declared_bytes() {
        let tmp = std::env::temp_dir().join("budlum-seed-unit-test");
        let _ = std::fs::remove_dir_all(&tmp);
        generate(&tmp).expect("generation must succeed");
        for seed in SEEDS {
            let got = std::fs::read(tmp.join(seed.name)).expect("the seed must be readable");
            assert_eq!(got, seed.bytes, "{}", seed.name);
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn self_test_passes_on_a_clean_run() {
        let msg = self_test().expect("the canary must pass");
        assert!(msg.contains("OK"), "{msg}");
    }

    #[test]
    fn default_out_dir_is_under_fuzz_corpus() {
        let d = default_out_dir(Path::new("/repo"));
        assert!(d.ends_with("fuzz/corpus/zkvm"), "{}", d.display());
    }
}
