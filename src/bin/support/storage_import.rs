//! `bud storage qr-import`: a content out of QR codes somebody sent.
//!
//! What came is one of two things. The pictures show the frames of an
//! object, any order, any enough of them; or they show a QR video, scene
//! after scene, which the machine plays. A directory of pictures, an APNG
//! and a frame stream are read here, a GIF by the machine; any other film
//! is taken apart by `ffmpeg` first, when it is there. A film that lacks a
//! frame is refused by the name of the frame.

use super::super::{Session, TempFile};
use super::{collect, open_offline, read_header, view_local, write_out, OfflineIndex};
use budlum_core::bud::assemble::AssembleError;
use budlum_core::bud::film_process::Machine;
use budlum_core::bud::limits::Profile;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The longest side a picture is brought to before it is read: the side the
/// picture reader takes, and five pixels a module of the largest code.
const SIDE: u32 = 1_000;

/// A directory of pictures this module made, gone with it.
struct Pictures(PathBuf);

impl Pictures {
    fn new(s: &Session) -> Result<Self, String> {
        let dir = s
            .state_dir
            .join(format!(".bud-qr-import-{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for Pictures {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `ffmpeg` over `input`; what it writes is named by `out`.
fn ffmpeg(input: &Path, filter: &str, out: &Path) -> Result<(), String> {
    // A file name that begins with a dash is still a file name.
    let input = std::path::absolute(input).map_err(|e| e.to_string())?;
    let run = Command::new("ffmpeg")
        .args(["-nostdin", "-v", "error", "-protocol_whitelist", "file"])
        .arg("-i")
        .arg(&input)
        .args(["-an", "-fps_mode", "passthrough", "-vf", filter])
        .arg(out)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "no `ffmpeg` on the path to take this film apart".to_owned()
            } else {
                format!("ffmpeg: {e}")
            }
        })?;
    if run.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&run.stderr);
    Err(format!(
        "ffmpeg does not read {}: {}",
        input.display(),
        said.lines().last().unwrap_or("no reason given")
    ))
}

/// The object whose frames `path` shows, its content into `out`. `None`
/// when no picture there shows a frame.
fn from_frames(
    s: &Session,
    path: &Path,
    beside: &Path,
    planes: u8,
    out: &Path,
) -> Result<Option<u64>, String> {
    let spool = s
        .state_dir
        .join(format!(".bud-qr-import-object-{}", std::process::id()));
    let guard = TempFile::new(&spool);
    let Ok(asm) = collect(path, planes, None, &spool) else {
        return Ok(None);
    };
    let frames = asm.frames_seen();
    let (mut file, object_len, object) = asm
        .finish_unnamed(&Profile::P0)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let header = read_header(&mut file)?;
    let whole = (header.encode_prefix().len() as u64).saturating_add(header.payload_len);
    if object_len < whole {
        // Whole segments at the end are missing: nothing in the frames
        // that came says so, the header does.
        let next = object_len.div_ceil(Profile::P0.segment_bytes());
        return Err(format!(
            "{}: {}",
            path.display(),
            AssembleError::MissingSegment(next)
        ));
    }
    let len = if header.is_sealed() {
        let (record, _) = s.record_of(&object)?;
        let (cat, _) = s.load_catalog()?;
        let view = cat.view();
        let key = view
            .entries
            .values()
            .find(|e| e.object == object)
            .and_then(|e| s.key_of(e));
        write_out(out, |w| {
            view_local(s, &object, &record, key.as_ref(), file, w)
        })?
    } else {
        let mut index = OfflineIndex::new(beside, &s.state_dir);
        write_out(out, |w| {
            open_offline(&mut index, file, object_len, &object, w)
        })?
    };
    drop(guard);
    println!(
        "{frames} frames of {}, {len} bytes to {}",
        hex::encode(object),
        out.display()
    );
    Ok(Some(len))
}

/// The QR video `film` shows, played into `out`.
fn from_film(s: &Session, film: &Path, out: &Path) -> Result<u64, String> {
    let played = s
        .state_dir
        .join(format!(".bud-qr-import-content-{}", std::process::id()));
    let guard = TempFile::new(&played);
    let len = std::fs::metadata(film).map_or(0, |m| m.len());
    Machine::find()
        .and_then(|m| m.play(film, len, &[], &played))
        .map_err(|e| e.to_string())?;
    let mut from = std::fs::File::open(&played).map_err(|e| e.to_string())?;
    let len = write_out(out, |w: &mut dyn Write| {
        std::io::copy(&mut from, w).map_err(|e| e.to_string())
    })?;
    drop(guard);
    println!("{len} bytes to {}", out.display());
    Ok(len)
}

/// Read the content in `input` into `out`.
pub(crate) fn import(s: &Session, input: &Path, planes: u8, out: &Path) -> Result<(), String> {
    std::fs::create_dir_all(&s.state_dir).map_err(|e| format!("{}: {e}", s.state_dir.display()))?;
    let beside = if input.is_dir() {
        input
    } else {
        input
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    };
    if from_frames(s, input, beside, planes, out)?.is_some() {
        return Ok(());
    }
    let first = match from_film(s, input, out) {
        Ok(_) => return Ok(()),
        Err(e) => e,
    };
    if input.is_dir() {
        return Err(format!("{}: {first}", input.display()));
    }
    // The machine reads a GIF as it is; what it says of one is the answer.
    let mut head = [0u8; 4];
    let gif = std::fs::File::open(input)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
        .is_ok()
        && head == *b"GIF8";
    if gif && first.contains("missing") {
        return Err(format!("{}: {first}", input.display()));
    }
    let pictures = Pictures::new(s)?;
    let scale = format!("scale=w={SIDE}:h={SIDE}:force_original_aspect_ratio=decrease,format=gray");
    ffmpeg(input, &scale, &pictures.0.join("%08d.png"))?;
    if from_frames(s, &pictures.0, beside, planes, out)?.is_some() {
        return Ok(());
    }
    let film = pictures.0.join("film.gif");
    ffmpeg(input, &scale, &film)?;
    from_film(s, &film, out)
        .map(|_| ())
        .map_err(|e| format!("{}: {e}", input.display()))
}
