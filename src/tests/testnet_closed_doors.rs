//! Launch verdicts for features that are closed on testnet because nothing
//! in the tree serves them: a type that exists but that no transaction,
//! RPC method, network protocol, command or mobile entry reaches. Each test
//! reads the tree, so wiring one of them in turns its verdict red and asks
//! for the row to be reopened with its own gates.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The `.rs` files under `roots` (relative to the crate) that contain
/// `needle`, as paths relative to the crate, this file left out.
fn files_naming(roots: &[&str], needle: &str) -> Vec<String> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for root in roots {
        rust_files(&base.join(root), &mut files);
    }
    let mut named: Vec<String> = files
        .into_iter()
        .filter(|f| !f.ends_with("tests/testnet_closed_doors.rs"))
        .filter(|f| std::fs::read_to_string(f).is_ok_and(|text| text.contains(needle)))
        .filter_map(|f| f.strip_prefix(base).ok().map(|p| p.display().to_string()))
        .collect();
    named.sort();
    named
}

/// Every method name the RPC server declares.
fn rpc_methods() -> Vec<String> {
    let api = include_str!("../rpc/api.rs");
    api.split("#[method(name = \"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

/// One-to-many open broadcast is not wired: the broadcast driver and its
/// gateway door live in their module and nothing else names them, no RPC
/// method or network protocol carries a live stream, and the command line
/// has no broadcast. A party call uses the sealed live chain instead
/// (`bud_live`).
#[test]
fn live_stream_is_closed_on_testnet() {
    let roots = ["src", "crates"];
    for needle in ["BroadcastDriver", "LiveGateway"] {
        assert_eq!(
            files_naming(&roots, needle),
            vec!["src/bud/live_broadcast.rs", "src/bud/mod.rs"],
            "{needle} is served somewhere"
        );
    }
    // `live` as a word of the method name (`bud_liveX`, `bud_storageLive`),
    // not inside one (`Deliveries`).
    for method in rpc_methods() {
        let names_live =
            method.contains("Live") || method.split('_').any(|w| w.starts_with("live"));
        assert!(
            !names_live && !method.to_ascii_lowercase().contains("broadcast"),
            "{method} serves a live stream"
        );
    }
    assert!(files_naming(&roots, "\"/budlum/bud/live").is_empty());
}

/// A storage mirror's attestation is checked by its own type and accepted
/// by no door: no transaction, RPC method or command takes one.
#[test]
fn storage_mirror_is_closed_on_testnet() {
    assert_eq!(
        files_naming(&["src", "crates"], "StorageMirrorAttestation"),
        vec!["src/bud/app_bundle.rs"]
    );
    for method in rpc_methods() {
        assert!(
            !method.to_ascii_lowercase().contains("storagemirror"),
            "{method} takes a storage mirror"
        );
    }
}

/// Small objects are placed as objects of their own: the aggregation
/// volume and its upload and view helpers exist, and no transaction, upload
/// path or command builds a volume.
#[test]
fn small_object_volumes_is_closed_on_testnet() {
    let roots = ["src", "crates"];
    for needle in [
        "prepare_volume_upload",
        "verify_volume_symbols",
        "AggregationVolume",
    ] {
        let users: Vec<String> = files_naming(&roots, needle)
            .into_iter()
            .filter(|f| {
                !matches!(
                    f.as_str(),
                    "src/bud/pipeline.rs" | "src/bud/volume.rs" | "src/bud/mod.rs"
                )
            })
            .collect();
        assert!(users.is_empty(), "{needle} is used by {users:?}");
    }
    let tx = include_str!("../bud/tx.rs");
    assert!(!tx.contains("Volume"), "a transaction registers a volume");
}

/// Parties behind NAT cannot meet: the network layer carries no relay,
/// hole punching or reachability probe, so a session needs both nodes
/// directly reachable.
#[test]
fn party_relay_is_closed_on_testnet() {
    let manifest = include_str!("../../Cargo.toml");
    let libp2p = manifest
        .split("libp2p = {")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .unwrap_or_default();
    for feature in ["\"relay\"", "\"dcutr\"", "\"autonat\""] {
        assert!(!libp2p.contains(feature), "libp2p carries {feature}");
    }
    let node = include_str!("../network/node.rs");
    assert!(!node.contains("relay::Behaviour") && !node.contains("dcutr::Behaviour"));
}

/// A phone holds no party session: the mobile core has no peer-to-peer
/// layer and the mobile bindings expose no party entry.
#[test]
fn party_mobile_is_closed_on_testnet() {
    for needle in ["party", "Party"] {
        let named = files_naming(&["mobile/core/src", "mobile/ffi/src"], needle);
        assert!(
            named.is_empty(),
            "the mobile tree names {needle}: {named:?}"
        );
    }
    for manifest in [
        include_str!("../../mobile/core/Cargo.toml"),
        include_str!("../../mobile/ffi/Cargo.toml"),
    ] {
        assert!(
            !manifest
                .lines()
                .any(|l| l.trim_start().starts_with("libp2p")),
            "the mobile tree carries a network layer"
        );
    }
}
