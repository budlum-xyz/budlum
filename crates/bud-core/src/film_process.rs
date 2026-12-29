//! The QR video machine as a process of its own.
//!
//! A node links neither the machine nor what it stands on. Whoever plays or
//! writes a video (a wallet on the command line, a member of a re-encoding
//! committee) runs the helper `bud-qrv` beside it, with 2 GiB of memory and
//! a time that grows with the content, so a hostile video costs one process
//! and never the caller.

use super::film::Cover;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Memory one run may take, in KiB, as `ulimit -v` counts it.
#[cfg(unix)]
const MEMORY_KIB: u64 = 2 << 20;
/// Seconds any run may take.
const LEAST_SECS: u64 = 60;
/// Content bytes a second of time is granted for: a third of what the
/// slowest lane writes on one processor.
const BYTES_A_SEC: u64 = 100_000;
/// Names the helper when it is not beside the program.
const HELPER_ENV: &str = "BUD_QRV";
/// How often a running helper is looked at.
const LOOK: Duration = Duration::from_millis(20);
/// The most bytes before the scenes that say what a video leans on.
const COVER_BYTES: u64 = 256;

/// Why the machine gave nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MachineError {
    /// No helper beside the program, in `BUD_QRV` or on the path.
    #[error("the QR video machine is not installed: put `bud-qrv` beside this program")]
    Absent,
    /// It ran longer than its time.
    #[error("the QR video machine ran out of time")]
    Slow,
    /// It refused, or fell.
    #[error("the QR video machine: {0}")]
    Failed(String),
    /// A file could not be read or written.
    #[error("{0}")]
    Io(String),
}

/// How a content became the video [`Machine::write`] left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// At once.
    Opened,
    /// Every opened place packed again as it was written.
    Checked,
    /// Its packages left closed.
    Closed,
}

/// The helper, found.
#[derive(Debug, Clone)]
pub struct Machine {
    helper: PathBuf,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> MachineError + '_ {
    move |e| MachineError::Io(format!("{}: {e}", path.display()))
}

/// The SHA-256 of a file.
///
/// # Errors
///
/// [`MachineError::Io`].
pub fn digest(path: &Path) -> Result<[u8; 32], MachineError> {
    let mut file = std::fs::File::open(path).map_err(io(path))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf).map_err(io(path))?;
        if n == 0 {
            return Ok(hasher.finalize().into());
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
}

/// A file this module made, gone with it.
struct Gone(PathBuf);

impl Drop for Gone {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Machine {
    /// The helper named by `BUD_QRV`, or the one beside this program.
    ///
    /// # Errors
    ///
    /// [`MachineError::Absent`].
    pub fn find() -> Result<Self, MachineError> {
        let name = format!("bud-qrv{}", std::env::consts::EXE_SUFFIX);
        // Whoever can start this program under another path can start any
        // program: where it lies decides nothing but which helper is found.
        let beside = std::env::current_exe() // nosemgrep: rust.lang.security.current-exe.current-exe
            .ok()
            .and_then(|p| Some(p.parent()?.join(&name)));
        std::env::var_os(HELPER_ENV)
            .map(PathBuf::from)
            .into_iter()
            .chain(beside)
            .find(|p| p.is_file())
            .map(Self::at)
            .ok_or(MachineError::Absent)
    }

    /// The helper at `path`.
    #[must_use]
    pub const fn at(path: PathBuf) -> Self {
        Self { helper: path }
    }

    fn run(&self, words: &[&Path], flags: &[&str], len: u64) -> Result<(), MachineError> {
        // The shell sets the limit, then becomes the helper.
        #[cfg(unix)]
        let mut command = {
            let mut c = Command::new("/bin/sh");
            c.arg("-c")
                .arg(format!(
                    "ulimit -v {MEMORY_KIB} 2>/dev/null; exec \"$0\" \"$@\""
                ))
                .arg(&self.helper);
            c
        };
        #[cfg(not(unix))]
        let mut command = Command::new(&self.helper);
        let mut child = command
            .args(words)
            .args(flags)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(io(&self.helper))?;
        let ends =
            Instant::now() + Duration::from_secs(LEAST_SECS.saturating_add(len / BYTES_A_SEC));
        let status = loop {
            match child.try_wait().map_err(io(&self.helper))? {
                Some(status) => break status,
                None if Instant::now() > ends => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(MachineError::Slow);
                }
                None => std::thread::sleep(LOOK),
            }
        };
        if status.success() {
            return Ok(());
        }
        let mut said = String::new();
        if let Some(err) = child.stderr.take() {
            let _ = err.take(512).read_to_string(&mut said);
        }
        let said = said.trim();
        Err(MachineError::Failed(if said.is_empty() {
            status.to_string()
        } else {
            said.to_owned()
        }))
    }

    /// Play the video in `film`, whose content is `len` bytes, into `out`.
    /// `sources` are files of the contents it leans on, in any order.
    ///
    /// What comes out is not yet the content: the caller holds it to its id.
    ///
    /// # Errors
    ///
    /// [`MachineError`].
    pub fn play(
        &self,
        film: &Path,
        len: u64,
        sources: &[PathBuf],
        out: &Path,
    ) -> Result<(), MachineError> {
        let mut words = vec![Path::new("open"), film, out];
        for s in sources {
            words.extend([Path::new("--with"), s.as_path()]);
        }
        self.run(&words, &[], len)
    }

    /// Draw the video in `film` as pictures of `stack` symbols each (1, 3, 6,
    /// 9 or 24) in the directory `out`. [`Self::play`] takes the directory in
    /// place of the video.
    ///
    /// # Errors
    ///
    /// [`MachineError`].
    pub fn draw(&self, film: &Path, len: u64, stack: u8, out: &Path) -> Result<(), MachineError> {
        let stack = stack.to_string();
        self.run(&[Path::new("show"), film, out], &["--stack", &stack], len)
    }

    /// Write what `content` leaves to be found by, traces and looks as
    /// JSON, to `out`.
    ///
    /// # Errors
    ///
    /// [`MachineError`].
    pub fn traces(&self, content: &Path, len: u64, out: &Path) -> Result<(), MachineError> {
        self.run(&[Path::new("traces"), content, out], &[], len)
    }

    /// Write `content` as a QR video at `film` and prove it once, whole: the
    /// video is played from its scenes alone and must give the content's
    /// SHA-256. A video that does not is written again with every place
    /// checked, then with its packages closed. `None` when none comes back:
    /// the content is then stored as it is.
    ///
    /// # Errors
    ///
    /// [`MachineError::Absent`] is not answered here; [`MachineError::Io`]
    /// for the caller's own files.
    pub fn write(
        &self,
        content: &Path,
        sources: &[PathBuf],
        film: &Path,
    ) -> Result<Option<Way>, MachineError> {
        let len = std::fs::metadata(content).map_err(io(content))?.len();
        let want = digest(content)?;
        let mut back = film.as_os_str().to_owned();
        back.push(".back");
        let back = Gone(PathBuf::from(back));
        for (way, flag) in [
            (Way::Opened, "--quick"),
            (Way::Checked, "--checked"),
            (Way::Closed, "--as-is"),
        ] {
            let mut words = vec![Path::new("make"), content, film];
            for s in sources {
                words.extend([Path::new("--with"), s.as_path()]);
            }
            let made = self
                .run(&words, &[flag], len)
                .and_then(|()| self.play(film, len, sources, &back.0))
                .is_ok_and(|()| digest(&back.0).is_ok_and(|d| d == want));
            if made {
                return Ok(Some(way));
            }
        }
        let _ = std::fs::remove_file(film);
        Ok(None)
    }
}

/// The cover of the video in the file `film`.
///
/// # Errors
///
/// [`MachineError`] for a file that is none.
pub fn cover_of(film: &Path) -> Result<Cover, MachineError> {
    let mut head = Vec::new();
    std::fs::File::open(film)
        .and_then(|f| f.take(COVER_BYTES).read_to_end(&mut head))
        .map_err(io(film))?;
    Cover::read(&head).map_err(|e| MachineError::Failed(e.to_string()))
}
