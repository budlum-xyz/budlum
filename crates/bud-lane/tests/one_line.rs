//! Every byte of a person leaves the device through the line.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

/// What a program sends bytes with.
const DOORS: &[&str] = &[
    "TcpStream",
    "UdpSocket",
    "UnixStream",
    "tokio::net",
    "reqwest",
    "ureq",
    "libp2p",
    "quinn",
    "Command::new",
];

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push((
                path.display().to_string(),
                fs::read_to_string(&path).unwrap(),
            ));
        }
    }
}

#[test]
fn no_other_module_sends_user_bytes() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for name in ["bud-circle", "bud-call", "bud-sync", "bud-app"] {
        let mut all = Vec::new();
        sources(&crates.join(name).join("src"), &mut all);
        assert!(!all.is_empty());
        for (path, text) in all {
            // The server for the programs of the same device: it only takes
            // connections, and only from the device itself.
            if path.ends_with("bud-app/src/http.rs") {
                assert!(text.contains("TcpListener::bind((\"127.0.0.1\", port))"));
                assert!(text.contains("ip().is_loopback()"));
                assert!(!text.contains("connect("));
                continue;
            }
            for door in DOORS {
                assert!(
                    !text.contains(door),
                    "{path} has {door}: it passes the line by"
                );
            }
        }
    }
}
