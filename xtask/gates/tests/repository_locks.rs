//! Each test pins one finding of the CI, gate and supply-chain
//! family to the repository state, so the fix cannot silently regress.
//!
//! The tests read repository files only. They live in the gate crate so they
//! build in seconds, apart from the node crate's test target.

use std::path::{Path, PathBuf};

/// The repository root; `BUDLUM_ROOT` points the tests at a staged copy (the
/// same switch the gate binary has), which is how a test is shown red against
/// the tree as it was before its fix.
fn root() -> PathBuf {
    std::env::var_os("BUDLUM_ROOT").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
        PathBuf::from,
    )
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// Every standalone workspace that ships a binary pins the release
/// hardening pair (`overflow-checks = true`, `panic = "abort"`).
#[test]
fn standalone_workspaces_pin_release_hardening() {
    let mut missing = Vec::new();
    for manifest in [
        "kani/Cargo.toml",
        "xtask/gates/Cargo.toml",
        "xtask/release/Cargo.toml",
        "xtask/tools/Cargo.toml",
        "crates/budl/Cargo.toml",
        "crates/note-packing/Cargo.toml",
    ] {
        let text = read(manifest);
        let table = text
            .split("[profile.release]")
            .nth(1)
            .map_or("", |t| t.split("\n[").next().unwrap_or(t));
        if !(table.contains("overflow-checks = true") && table.contains("panic = \"abort\"")) {
            missing.push(manifest);
        }
    }
    assert!(
        missing.is_empty(),
        "no release hardening pins in {missing:?}"
    );
}

/// The tool sources carry no leftover Turkish messages.
#[test]
fn tool_sources_have_no_turkish_messages() {
    let mut hits = Vec::new();
    for file in [
        "xtask/tools/src/prepush.rs",
        "xtask/tools/src/seed_corpus.rs",
    ] {
        let text = read(file);
        for word in ["bulunamadi", "Varsayilan", "cikti dizini"] {
            if text.contains(word) {
                hits.push(format!("{file}: {word}"));
            }
        }
    }
    assert!(hits.is_empty(), "Turkish left in tools: {hits:?}");
}

/// No workflow names the deleted `fix/architecture-tip-adlari` branch,
/// and Dependabot covers every tracked `Cargo.lock` directory.
#[test]
fn workflows_and_dependabot_are_current() {
    let dir = root().join(".github/workflows");
    let mut stale = Vec::new();
    for entry in std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        if std::path::Path::new(&name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("yml"))
            && std::fs::read_to_string(entry.path())
                .is_ok_and(|t| t.contains("fix/architecture-tip-adlari"))
        {
            stale.push(name);
        }
    }
    stale.sort();
    assert!(
        stale.is_empty(),
        "workflows naming the deleted branch: {stale:?}"
    );

    let dependabot = read(".github/dependabot.yml");
    for lock_dir in [
        "/bud",
        "/budzero",
        "/fuzz",
        "/crates/ai-inference",
        "/crates/budl",
        "/crates/budlum-explorer",
        "/crates/note-packing",
        "/crates/wallet-core",
        "/xtask/gates",
        "/xtask/release",
        "/xtask/tools",
    ] {
        assert!(
            dependabot.contains(&format!("\"{lock_dir}\"")),
            "dependabot.yml does not cover {lock_dir}"
        );
    }
}

/// The throughput benchmarks do not clamp sizes and times to
/// `u32::MAX`, which silently capped any larger measurement.
#[test]
fn micro_benches_do_not_clamp_to_u32_max() {
    for file in ["benches/micro/ratio_rayon.rs"] {
        let text = read(file);
        for clamp in [
            "u32::try_from(bytes)",
            "u32::try_from(serial.as_micros())",
            "u32::try_from(pool.as_micros())",
        ] {
            assert!(!text.contains(clamp), "{file} clamps with `{clamp}`");
        }
    }
}

/// The binding directive is an external planning input, not a repository
/// document. Keep it outside the source tree so an upload cannot reintroduce
/// untranslated planning text into the repository-wide source checks.
#[test]
fn binding_directive_stays_outside_repository() {
    let path = root().join("THE_BUDLUM_DIREKTIF.md");
    let entry = std::fs::symlink_metadata(&path);
    assert!(
        matches!(&entry, Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        "the binding directive must stay outside the repository tree: {}",
        path.display()
    );
}

/// Keep future uploads from adding the external planning input back to git.
/// The absence check above catches a tracked copy; this pins the ignore rule
/// that prevents an accidental re-upload from entering the index.
#[test]
fn binding_directive_has_a_root_ignore_rule() {
    let ignore = read(".gitignore");
    assert!(
        ignore
            .lines()
            .any(|line| line.trim() == "/THE_BUDLUM_DIREKTIF.md"),
        ".gitignore must pin the root binding directive"
    );
}

/// The kani workspace carries a `Cargo.lock`, so `--locked` resolves
/// and the lock-freshness step in CI sees it.
#[test]
fn kani_workspace_has_a_lockfile() {
    let lock = read("kani/Cargo.lock");
    assert!(lock.contains("name = \"budlum-kani\""));
}

/// The indexer binary has an explicit `[[bin]]` entry.
#[test]
fn indexer_binary_is_registered() {
    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("name = \"budlum-indexer\"\npath = \"src/bin/budlum-indexer.rs\""),
        "no explicit [[bin]] for budlum-indexer"
    );
}

/// `required_fee` is the admission fee quote that `chain_actor` answers
/// `get_required_fee` with. The consensus-write gate must classify it as a
/// read, so the gate does not refuse the pure quote on a clean tree.
#[test]
fn required_fee_is_classified_as_a_read() {
    let gate = read("xtask/gates/src/gates/no_out_of_block_consensus_writes.rs");
    let names = gate
        .split("const READ_NAMES: &[&str] = &[")
        .nth(1)
        .and_then(|t| t.split("];").next())
        .unwrap_or_default();
    assert!(
        names.contains("\"required_fee\""),
        "required_fee must be listed in READ_NAMES"
    );
}

/// Integer ceiling division avoids a manual addition that can overflow and
/// keeps the Bloom-filter sizing operation explicit.
#[test]
fn the_bloom_filter_uses_div_ceil() {
    let src = read("src/bud/dedup_index.rs");
    assert!(
        src.contains("bits.div_ceil(64)"),
        "the filter must use the checked integer method, not a manual ceiling"
    );
    assert!(
        !src.contains("((bits + 63) / 64)"),
        "a manual div_ceil reimplementation is a denied clippy lint"
    );
}

/// Checked slices and zipped iterators keep these runtime paths panic-free.
#[test]
fn the_two_runtime_indexes_are_panic_free() {
    let http = read("src/bin/support/http.rs");
    assert!(
        http.contains("octets.get_mut(8..)"),
        "the IPv6 bucket must use get_mut, not a runtime slice index"
    );
    let filter = read("src/bud/dedup_index.rs");
    // Either constant-size chunking API is acceptable: `as_chunks` yields
    // arrays and `chunks_exact` yields slices. What the lock is really about is
    // that the lanes are filled by `zip`, never by a runtime index.
    assert!(
        filter.contains("lanes.iter_mut().zip(digest.as_chunks::<8>().0)"),
        "the digest lanes must be filled by zip, not a runtime index"
    );
    assert!(
        !filter.contains("lanes[i] = v"),
        "a runtime index on the lane array is outside the indexing baseline"
    );
}

/// The B.U.D. key-backup parser reads untrusted bytes, so it must not index
/// them: `pair[..32]` panics out of bounds on a body that somehow reached it
/// short, and a panic in a parser is a denial of service on every node that
/// loads the package.
#[test]
fn the_key_backup_parser_indexes_nothing() {
    let keys = read("crates/bud-core/src/keys.rs");
    assert!(
        keys.contains("pair.as_chunks::<32>().0"),
        "the backup pair must be split by pattern, not by range"
    );
    assert!(
        !keys.contains("pair[..32]") && !keys.contains("pair[32..64]"),
        "a runtime range index on untrusted backup bytes is outside the indexing baseline"
    );
}

/// Pin the formatter-stable shapes around these protocol vectors and calls.
#[test]
fn bud_source_shapes_match_the_formatter() {
    let codec = read("crates/bud-codec/src/lib.rs");
    assert!(
        codec.contains("0x20, // single segment, one-byte content size"),
        "the codec vector is not rustfmt-shaped"
    );
    let bof1 = read("crates/bud-core/src/bof1.rs");
    assert!(
        bof1.contains("bud_codec::decode(codec, &payload, id.len).map_err"),
        "the BOF-1 decoder call is not rustfmt-shaped"
    );
    let door = read("src/tests/bud_door.rs");
    assert!(
        door.contains("state.calculate_state_root(),\n        root,"),
        "the state-root assertion is not rustfmt-shaped"
    );
}

/// The Android source level, build plugin and runner toolchain must stay compatible.
#[test]
fn android_compile_sdk_uses_a_compatible_toolchain() {
    let app = read("mobile/android/app/build.gradle.kts");
    assert!(app.contains("compileSdk = 36"));
    let plugins = read("mobile/android/build.gradle.kts");
    assert!(plugins.contains("id(\"com.android.application\") version \"8.9.1\""));
    let workflow = read(".github/workflows/mobile.yml");
    assert_eq!(workflow.matches("gradle-version: \"8.11.1\"").count(), 2);
    assert!(workflow.contains("android-gradle:"));
    assert!(workflow.contains("gradle assembleDebug --no-daemon"));
    assert!(workflow.contains("gradle testDebugUnitTest --no-daemon"));
}

/// The pool-deposit economy has exactly one table
/// (`src/tokenomics/pool_deposit.rs`): consumers take `policy_of(...)` and
/// never carry an inline amount, so the K/TTL numbers cannot fork silently
/// at a call site.
#[test]
fn pool_deposit_amounts_come_only_from_the_single_table() {
    let table = read("src/tokenomics/pool_deposit.rs");
    assert!(
        table.contains("const POOL_DEPOSIT_ATOM"),
        "the single table lost its atom"
    );
    assert!(
        !table.contains("pub const POOL_DEPOSIT_ATOM"),
        "the atom is the table's own unit: consumers take whole policies"
    );
    assert!(
        table.contains("pub const fn policy_of"),
        "the single table lost its lookup"
    );
    let module = read("src/tokenomics/mod.rs");
    assert!(
        module.contains("pub mod pool_deposit;"),
        "the table module is unregistered"
    );
    // Every escrow call site in the consumer passes a named policy value,
    // never a literal: a digit inside the call is a forked constant.
    let executor = read("src/execution/executor.rs");
    assert!(
        executor.contains("pool_deposit::policy_of"),
        "the consumer stopped reading the table"
    );
    let mut forked = Vec::new();
    for (i, line) in executor.lines().enumerate() {
        if (line.contains("lock_pool_deposit(") || line.contains("move_pool_deposit_claim("))
            && line.chars().any(|c| c.is_ascii_digit())
        {
            forked.push(i + 1);
        }
    }
    assert!(
        forked.is_empty(),
        "inline deposit amounts at src/execution/executor.rs lines {forked:?}: take the value from pool_deposit::policy_of"
    );
}

/// `bud-core` is what a browser and a phone build: nothing in its lock file
/// is a node, a socket, a runtime or a database, and its sources open none.
#[test]
fn bud_core_holds_no_node_dependency() {
    let lock = read("crates/bud-core/Cargo.lock");
    assert!(
        lock.contains("name = \"bud-core\""),
        "the lock file is its own"
    );
    for barred in [
        "budlum-core",
        "tokio",
        "libp2p",
        "sled",
        "jsonrpsee",
        "reqwest",
        "hyper",
        "rustls",
        "aws-lc-sys",
    ] {
        // `js-sys` names tokio for Emscripten under an unstable switch; no
        // build here turns it on.
        let users: Vec<&str> = lock
            .split("[[package]]")
            .filter(|p| p.lines().any(|l| l.trim() == format!("\"{barred}\",")))
            .filter_map(|p| p.lines().find_map(|l| l.strip_prefix("name = ")))
            .collect();
        if barred == "tokio" && users == ["\"js-sys\""] {
            continue;
        }
        assert!(
            !lock.contains(&format!("name = \"{barred}\"")),
            "bud-core reaches `{barred}` through {users:?}"
        );
    }
    let mut open = vec![root().join("crates/bud-core/src")];
    let mut seen = 0;
    while let Some(dir) = open.pop() {
        for entry in std::fs::read_dir(&dir).expect("bud-core sources").flatten() {
            let path = entry.path();
            if path.is_dir() {
                open.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source file");
            seen += 1;
            let runner = path.ends_with("bud-core/src/film_process.rs");
            for barred in ["std::net", "std::process::Command", "std::os::unix::net"] {
                if runner && barred == "std::process::Command" {
                    continue;
                }
                assert!(!text.contains(barred), "{}: {barred}", path.display());
            }
        }
    }
    assert!(seen > 30, "only {seen} sources were read");
    // The one that runs a program: the QR video helper beside a node or a
    // wallet. A page is built without it.
    let lib = read("crates/bud-core/src/lib.rs");
    assert!(
        lib.contains("#[cfg(not(target_family = \"wasm\"))]\npub mod film_process;"),
        "a page would build the module that runs the helper"
    );
}
