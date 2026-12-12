//! `budlum-ee-budzero` Unix-domain-socket worker daemon.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use budlum_ee_budzero::BudZeroWorker;
use budlum_uel_abi::transport::{serve_connection, ServeEnd};

fn bind_worker_socket(socket_path: &Path) -> Result<UnixListener, String> {
    if socket_path.as_os_str().is_empty() {
        return Err("empty socket path".into());
    }
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to remove non-socket path {}",
                    socket_path.display()
                ));
            }
            fs::remove_file(socket_path).map_err(|e| {
                format!(
                    "failed to remove stale socket {}: {e}",
                    socket_path.display()
                )
            })?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("failed to inspect {}: {e}", socket_path.display()));
        }
    }
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("failed to bind {}: {e}", socket_path.display()))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to secure socket {}: {e}", socket_path.display()))?;
    Ok(listener)
}

fn parse_socket_arg() -> Result<PathBuf, String> {
    let mut args = env::args().skip(1);
    let mut socket: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        if arg == "--socket" {
            let val = args
                .next()
                .ok_or_else(|| "missing value after --socket".to_string())?;
            if val.is_empty() || socket.is_some() {
                return Err("usage: budlum-ee-budzero --socket <unix-socket-path>".into());
            }
            socket = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--socket=") {
            if val.is_empty() || socket.is_some() {
                return Err("usage: budlum-ee-budzero --socket <unix-socket-path>".into());
            }
            socket = Some(PathBuf::from(val));
        } else {
            return Err(format!(
                "unexpected argument `{arg}`; usage: budlum-ee-budzero --socket <unix-socket-path>"
            ));
        }
    }
    socket.ok_or_else(|| "usage: budlum-ee-budzero --socket <unix-socket-path>".into())
}

fn main() -> ExitCode {
    let socket_path = match parse_socket_arg() {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let listener = match bind_worker_socket(&socket_path) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(1);
        }
    };

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let mut worker = BudZeroWorker;
                if matches!(serve_connection(stream, &mut worker), Ok(ServeEnd::Faulted)) {
                    // Engine panicked: exit with EX_TEMPFAIL so the supervisor restarts a fresh process.
                    return ExitCode::from(75);
                }
            }
            Err(err) => {
                eprintln!("accept error: {err}");
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}
