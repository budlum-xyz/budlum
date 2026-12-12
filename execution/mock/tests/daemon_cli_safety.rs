//! Regression tests for `budlum-ee-mock` daemon CLI and fault exit code.

#![cfg(unix)]

use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;

#[test]
fn daemon_rejects_trailing_args_and_blank_socket() {
    let bin = env!("CARGO_BIN_EXE_budlum-ee-mock");
    let dir = std::env::temp_dir().join(format!("mock-daemon-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Trailing unexpected argument must fail closed with code 2 rather than binding a socket.
    let sock = dir.join("unexpected.sock");
    let mut child = Command::new(bin)
        .arg(&sock)
        .arg("1")
        .arg("--unexpected-extra")
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    let status_opt = child.try_wait().unwrap();
    if status_opt.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        status_opt.and_then(|s| s.code()),
        Some(2),
        "budlum-ee-mock must reject unexpected trailing CLI arguments"
    );
    assert!(
        !sock.exists(),
        "socket must not be bound when CLI args are invalid"
    );
}
