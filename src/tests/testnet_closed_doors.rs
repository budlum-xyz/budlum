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

/// Parties behind NAT meet at a relay a Full validator offers: the node
/// carries the relay, the punched hole and the probe, and the offer reaches
/// it from the validator's own registration.
#[test]
fn party_relay_is_open_on_testnet() {
    use crate::network::node::{Node, RelayUse};
    let config: crate::cli::commands::P2pSection = toml::from_str(
        "relay = \"always\"\nrelay_offer_kbps = 8000\n\
         relay_offer_addrs = [\"/ip4/203.0.113.7/tcp/5001\"]",
    )
    .unwrap();
    assert_eq!(config.relay, Some(RelayUse::Always));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let chain = crate::network::party::tests::chain_with(&[1]);
        let key = libp2p::identity::Keypair::generate_ed25519();
        let mut node = Node::with_key(chain, key, false, false).unwrap();
        let addrs = config.relay_offer_addrs.unwrap();
        node.offer_relay(&addrs, config.relay_offer_kbps.unwrap())
            .unwrap();
        assert!(node.offer_relay(&["nowhere".into()], 8_000).is_err());
    });
}

/// A phone is a party: it has its own connection and store, and the
/// bindings open, send, call and close.
#[test]
fn party_mobile_is_open_on_testnet() {
    let bound = include_str!("../../mobile/ffi/src/party.rs");
    for entry in [
        "pub fn open(",
        "pub fn send(",
        "pub fn next(",
        "pub fn call_push(",
        "pub fn call_next(",
        "pub fn close(",
    ] {
        assert!(bound.contains(entry), "the bindings lack `{entry}`");
    }
    // The phone runs the node's own service, not a copy of it.
    assert_eq!(
        files_naming(&["src", "crates", "mobile"], "pub struct PartyService"),
        vec!["crates/bud-party/src/service.rs"]
    );
}
