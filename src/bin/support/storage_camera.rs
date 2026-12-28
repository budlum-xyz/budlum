//! `bud storage qr --optical p2-…|reference` and `qr-measure`: an object as
//! glyph pictures or as a reference scene session, the photos of either read
//! back into a frame stream, and the bench that sets them side by side.

use super::{create_private, pictures_in, ObjectKey, TempFile};
use bud_camera::channel::Channel;
use bud_camera::glyph::{self, GlyphProfile};
use bud_camera::session::{Receiver, Scene, Seen, Session};
use bud_camera::{measure, Picture, MAX_SIDE};
use budlum_core::bud::frame::BudFrame;
use budlum_core::bud::limits::Profile;
use budlum_core::bud::meter::Meter;
use budlum_core::bud::qr::container::{FrameStreamHeader, FrameStreamWriter};
use budlum_core::bud::qr::optical::decode_png_raster_within;
use budlum_core::bud::qr::png::{write_png, PngShape};
use std::collections::BTreeMap;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

/// Pictures a second the score and the bench reckon with.
const FPS: usize = 30;

/// What every session of this program is drawn from: sender and receiver
/// need no word about it.
const SEED: u64 = 0x4255_444C_554D_3534;

/// A way to show frames to a camera other than a QR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Camera {
    /// Pictures that stand alone.
    Glyph(GlyphProfile),
    /// Scenes read against a lesson.
    Session(Session),
}

/// Parse `p2-<candidate>`, `reference` or `reference:<cell px>`.
pub(crate) fn parse(s: &str) -> Option<Camera> {
    if let Some(profile) = glyph::candidate(s) {
        return Some(Camera::Glyph(profile));
    }
    let session = Session::new(SEED);
    let cell_px = match s.strip_prefix("reference")? {
        "" => session.cell_px,
        rest => rest.strip_prefix(':')?.parse().ok()?,
    };
    let session = Session { cell_px, ..session };
    (session.room() > 0).then_some(Camera::Session(session))
}

impl Camera {
    fn symbols(&self, wire: usize) -> usize {
        let room = match self {
            Self::Glyph(p) => p.room(),
            Self::Session(s) => s.room(),
        };
        room.checked_div(wire).unwrap_or(0).min(255)
    }
}

/// Draws the frames of one object into the pictures of a directory.
pub(super) struct Drawer<'a> {
    camera: Camera,
    dir: &'a Path,
    each: usize,
    group: Vec<Vec<u8>>,
    pictures: usize,
}

impl<'a> Drawer<'a> {
    pub(super) fn new(camera: Camera, framing: &Profile, dir: &'a Path) -> Result<Self, String> {
        // The wire of a frame: 26 bytes and its symbol.
        let each = camera.symbols(26 + usize::from(framing.symbol_size));
        if each == 0 {
            return Err("one symbol is more than such a picture carries".into());
        }
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Self {
            camera,
            dir,
            each,
            group: Vec::with_capacity(each),
            pictures: 0,
        })
    }

    pub(super) fn push(&mut self, wire: Vec<u8>) -> Result<(), String> {
        self.group.push(wire);
        if self.group.len() == self.each {
            self.flush()?;
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<(), String> {
        if self.group.is_empty() {
            return Ok(());
        }
        self.flush()
    }

    fn flush(&mut self) -> Result<(), String> {
        let picture = match self.camera {
            Camera::Glyph(profile) => glyph::draw(&profile, &self.group),
            Camera::Session(session) => {
                loop {
                    let taught = match session.scene(self.pictures) {
                        Scene::Lock => session.lock(),
                        Scene::Pilot(k) => session.pilot(k),
                        Scene::Data(_) => break,
                    };
                    self.write(&taught)?;
                }
                session.data(&self.group)
            }
        }
        .map_err(|e| e.to_string())?;
        self.group.clear();
        self.write(&picture)
    }

    fn write(&mut self, picture: &Picture) -> Result<(), String> {
        let path = self.dir.join(format!("{:06}.png", self.pictures));
        std::fs::write(&path, png_of(picture)?).map_err(|e| format!("{}: {e}", path.display()))?;
        self.pictures += 1;
        Ok(())
    }
}

fn png_of(p: &Picture) -> Result<Vec<u8>, String> {
    let side = |v: usize| u32::try_from(v).map_err(|_| "the picture is too large");
    let shape = PngShape {
        width: side(p.width)?,
        height: side(p.height)?,
        depth: 8,
        color: 2,
    };
    let mut raw = Vec::with_capacity(p.height * (1 + 3 * p.width));
    for row in p.rgb.chunks(p.width.max(1)) {
        raw.push(0);
        raw.extend_from_slice(row.as_flattened());
    }
    write_png(&shape, None, None, &raw).map_err(|e| e.to_string())
}

fn picture_of(path: &Path) -> Result<Picture, String> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let png = std::fs::read(path).map_err(|e| at(&e))?;
    let side = u32::try_from(MAX_SIDE).unwrap_or(u32::MAX);
    let raster = decode_png_raster_within(&png, side).map_err(|e| at(&e))?;
    Ok(Picture {
        width: raster.width,
        height: raster.height,
        rgb: raster.rgb,
    })
}

/// What the photos of a directory gave.
#[derive(Default)]
struct Taken {
    pictures: usize,
    /// Pictures that taught instead of carrying frames.
    lessons: usize,
    unread: usize,
    repaired: usize,
    repeats: usize,
    frames: BTreeMap<(u64, u32), BudFrame>,
}

fn take(path: &Path, camera: Camera) -> Result<Taken, String> {
    let pictures = if path.is_dir() {
        pictures_in(path)?
    } else {
        vec![PathBuf::from(path)]
    };
    let mut receiver = match camera {
        Camera::Session(s) => Some(Receiver::new(s).map_err(|e| e.to_string())?),
        Camera::Glyph(_) => None,
    };
    let mut out = Taken {
        pictures: pictures.len(),
        ..Taken::default()
    };
    for path in &pictures {
        let photo = picture_of(path)?;
        let seen = match (camera, receiver.as_mut()) {
            (Camera::Glyph(p), _) => {
                glyph::read(&p, &photo).map(|r| Seen::Frames(r.frames, r.repaired))
            }
            (Camera::Session(_), Some(r)) => r.see(&photo),
            (Camera::Session(_), None) => return Err("no receiver".into()),
        };
        let (wires, repaired) = match seen {
            Ok(Seen::Frames(wires, repaired)) => (wires, repaired),
            Ok(Seen::Lock | Seen::Pilot(_)) => {
                out.lessons += 1;
                continue;
            }
            // The fountain needs only enough of them.
            Err(_) => {
                out.unread += 1;
                continue;
            }
        };
        out.repaired += repaired;
        let mut meter = Meter::for_object(1 << 24);
        for wire in wires {
            let Ok(frame) = BudFrame::decode_wire(&wire, &mut meter) else {
                continue;
            };
            let key = (frame.segment, frame.esi);
            out.repeats += usize::from(out.frames.insert(key, frame).is_some());
        }
    }
    Ok(out)
}

/// Read the photos at `path` into a frame stream at `dest`, which plays as
/// any other does. The stream lives as long as the guard.
pub(crate) fn transcribe(
    path: &Path,
    camera: Camera,
    commitment: &ObjectKey,
    dest: &Path,
) -> Result<TempFile, String> {
    let taken = take(path, camera)?;
    let Some(first) = taken.frames.values().next() else {
        return Err(format!("{}: no frame was read", path.display()));
    };
    let symbol_size = u16::try_from(first.data.len()).map_err(|_| "symbol size")?;
    let header = FrameStreamHeader {
        profile_id: u16::from(symbol_size != Profile::P0.symbol_size),
        symbol_size,
        frame_count: taken.frames.len() as u64,
        commitment: *commitment,
    };
    let guard = TempFile::new(dest);
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", dest.display());
    let mut w = FrameStreamWriter::new(BufWriter::new(create_private(dest)?), header)
        .map_err(|e| at(&e))?;
    for frame in taken.frames.values() {
        w.push(frame).map_err(|e| at(&e))?;
    }
    w.finish()
        .and_then(|w| {
            w.into_inner()
                .map(drop)
                .map_err(|e| budlum_core::bud::qr::container::ContainerError::Io(e.to_string()))
        })
        .map_err(|e| at(&e))?;
    Ok(guard)
}

/// Report what the photos of `dir` gave: the share read, what a second of
/// them carries, and the symbols still missing.
pub(crate) fn score(dir: &Path, camera: Camera) -> Result<(), String> {
    let t = take(dir, camera)?;
    let shown = t.pictures - t.lessons;
    let read = shown - t.unread;
    let pct = (read * 100).checked_div(shown).unwrap_or(0);
    println!(
        "{} pictures, {} of them lessons, {read} of {shown} read ({pct}%), {} bytes repaired, {} repeats",
        t.pictures, t.lessons, t.repaired, t.repeats
    );
    let bytes: usize = t.frames.values().map(|f| f.data.len()).sum();
    println!(
        "{} net bytes a second at {FPS} pictures a second",
        (bytes * FPS).checked_div(t.pictures).unwrap_or(0)
    );
    let mut segments: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for frame in t.frames.values() {
        let entry = segments
            .entry(frame.segment)
            .or_insert((u64::from(frame.source_symbols), 0));
        entry.1 += 1;
    }
    for (segment, (k, distinct)) in segments {
        println!(
            "segment {segment}: {distinct} distinct of k = {k}, missing {}",
            k.saturating_sub(distinct)
        );
    }
    Ok(())
}

/// Print the bench: P2's candidates and the reference mode over the modelled
/// `channel`, or over all of them.
pub(crate) fn bench(channel: Option<&str>, scenes: usize) -> Result<(), String> {
    if scenes == 0 {
        return Err("--scenes is at least 1".into());
    }
    let mut any = false;
    println!("| Channel (model) | Way | Frames read | Net bytes a second |");
    println!("| --- | --- | --- | --- |");
    for (name, model) in Channel::NAMED {
        if channel.is_some_and(|c| c != name) {
            continue;
        }
        any = true;
        for s in measure::measure(&model, usize::from(Profile::P0.symbol_size), scenes, FPS) {
            println!(
                "| {name} | {} | {} of {} | {} |",
                s.name, s.read, s.shown, s.bytes_per_second
            );
        }
    }
    if any {
        Ok(())
    } else {
        Err("--channel is good, middle or poor".into())
    }
}
