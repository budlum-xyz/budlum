//! Regression tests for `budlum-ee-budzero` daemon CLI and socket safety.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::process::Command;
use std::thread;
use std::time::Duration;

#[test]
fn daemon_refuses_clobbering_regular_file_extra_args_and_enforces_0600() {
    let bin = env!("CARGO_BIN_EXE_budlum-ee-budzero");
    let dir = std::env::temp_dir().join(format!("budzero-daemon-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Regular file at --socket path MUST NOT be unlinked or replaced.
    let victim = dir.join("precious-key.bin");
    fs::write(&victim, b"secret-key-material").unwrap();

    let mut child = Command::new(bin)
        .arg("--socket")
        .arg(&victim)
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    let status_opt = child.try_wait().unwrap();
    if status_opt.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(
        status_opt.is_some_and(|s| !s.success()),
        "budlum-ee-budzero must exit immediately with non-zero status on regular file path"
    );
    let meta = fs::symlink_metadata(&victim).expect("victim file must still exist");
    assert!(
        meta.file_type().is_file() && !meta.file_type().is_socket(),
        "victim regular file was replaced by a Unix socket!"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"secret-key-material");

    // 2. Extra / unknown CLI arguments must exit immediately with status 2 without binding.
    let extra_sock = dir.join("extra.sock");
    let mut extra_child = Command::new(bin)
        .arg("--bogus")
        .arg("--socket")
        .arg(&extra_sock)
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(120));
    let extra_status = extra_child.try_wait().unwrap();
    if extra_status.is_none() {
        let _ = extra_child.kill();
        let _ = extra_child.wait();
    }
    assert_eq!(extra_status.and_then(|s| s.code()), Some(2));
    assert!(!extra_sock.exists());

    // 3. Valid fresh socket must be restricted to mode 0o600.
    let good_sock = dir.join("worker.sock");
    let mut good_child = Command::new(bin)
        .arg("--socket")
        .arg(&good_sock)
        .spawn()
        .unwrap();
    for _ in 0..30 {
        if good_sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let sock_meta = fs::symlink_metadata(&good_sock).expect("worker socket must exist");
    let mode = sock_meta.permissions().mode() & 0o777;
    let _ = good_child.kill();
    let _ = good_child.wait();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        mode, 0o600,
        "UEL worker socket must enforce 0o600 permissions"
    );
}
