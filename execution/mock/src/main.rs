//! Standalone Unix-socket worker binary serving [`budlum_uel_abi::mock::MockEe`].
//!
//! Usage: `budlum-ee-mock <socket-path> [ee-id-u8]`

#![forbid(unsafe_code)]

use budlum_uel_abi::EeId;
use std::process::ExitCode;

#[cfg(unix)]
fn run_unix() -> ExitCode {
    use budlum_uel_abi::mock::MockEe;
    use budlum_uel_abi::transport::{ServeEnd, serve_connection};
    use std::os::unix::net::UnixListener;

    let mut args = std::env::args().skip(1);
    let Some(socket_path) = args.next() else {
        eprintln!("usage: budlum-ee-mock <socket-path> [ee-id-u8]");
        return ExitCode::from(2);
    };
    if socket_path.trim().is_empty() {
        eprintln!("usage: budlum-ee-mock <socket-path> [ee-id-u8]");
        return ExitCode::from(2);
    }
    let ee_byte = match args.next() {
        Some(raw) => match raw.parse::<u8>() {
            Ok(id) => id,
            Err(err) => {
                eprintln!("invalid ee-id `{raw}`: {err}");
                return ExitCode::from(2);
            }
        },
        None => EeId::EVM.0,
    };
    if let Some(extra) = args.next() {
        eprintln!(
            "unexpected extra argument `{extra}`; usage: budlum-ee-mock <socket-path> [ee-id-u8]"
        );
        return ExitCode::from(2);
    }

    match std::fs::symlink_metadata(&socket_path) {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt as _;
            if !meta.file_type().is_socket() {
                eprintln!("refusing to overwrite non-socket path `{socket_path}`");
                return ExitCode::from(1);
            }
            if let Err(err) = std::fs::remove_file(&socket_path) {
                eprintln!("failed to remove stale socket `{socket_path}`: {err}");
                return ExitCode::from(1);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            eprintln!("failed to inspect `{socket_path}`: {err}");
            return ExitCode::from(1);
        }
    }
    let listener = match UnixListener::bind(&socket_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind UEL worker socket `{socket_path}`: {err}");
            return ExitCode::from(1);
        }
    };
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(err) =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        {
            eprintln!("failed to restrict UEL worker socket `{socket_path}` permissions: {err}");
            return ExitCode::from(1);
        }
    }

    let mut env = MockEe::new(EeId(ee_byte));
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(err) => {
                eprintln!("accept failed on `{socket_path}`: {err}");
                return ExitCode::from(1);
            }
        };
        match serve_connection(stream, &mut env) {
            Ok(ServeEnd::Closed) => {}
            Ok(ServeEnd::Faulted) => {
                // Report worker fault exit code (EX_TEMPFAIL) so supervisor spawns a fresh process.
                return ExitCode::from(75);
            }
            Err(err) => {
                eprintln!("transport error on `{socket_path}`: {err}");
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(not(unix))]
fn run_unix() -> ExitCode {
    eprintln!("budlum-ee-mock requires Unix domain sockets (`cfg(unix)`)");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    run_unix()
}
