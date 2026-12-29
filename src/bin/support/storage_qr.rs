//! `bud storage qr`: an object as frames, in pictures or a frame stream,
//! and back.
//!
//! Rendering reads the object's verified bytes segment by segment into a
//! spool file and frames them from there, so memory is one segment however
//! long the object. Playing reads a container (a picture directory, an
//! APNG or a frame stream file) one picture or frame at a time into the
//! assembler, which decodes at most four segments at once into a spool
//! file and holds the result to the object commitment. The content then
//! opens the way `get` opens it: a sealed object under its catalog key, a
//! derivative against its base, a map against its bases. A base is looked
//! for first beside the container, as `<commitment hex>.<extension>`, then
//! on the network.
//!
//! `--offline --expect <commitment>` calls no node: the object is held to
//! the commitment given, and a derivative's or a map's bases come from the
//! containers beside it.

use super::{
    composite_put::map_digests_of_object, create_private, FileBase, ObjectKey, ObjectRecord,
    Session, TempFile,
};
use budlum_core::bud::assemble::{FrameAssembler, Taken};
use budlum_core::bud::bof1::Header;
use budlum_core::bud::composite::{self, BaseViewer, SpooledBases};
use budlum_core::bud::content_id::{ContentId, ContentIdKind, ContentKey};
use budlum_core::bud::frame::{stream_object_frames, BudFrame, FrameWireError};
use budlum_core::bud::limits::{BudLimits, OpticalProfile, Profile};
use budlum_core::bud::meter::Meter;
use budlum_core::bud::pipeline::view_derived_object_at;
use budlum_core::bud::qr::container::{
    pictures_for, recognize, ApngReader, ApngWriter, ContainerKind, FrameStreamHeader,
    FrameStreamReader, FrameStreamWriter,
};
use budlum_core::bud::qr::layout::{read_png, render_png, OpticalLayout, RasterKind};
use budlum_core::bud::qr::optical::detect_plane_frames;
use budlum_core::bud::segment::Segmentation;
use budlum_core::bud::stream::{object_stream, view_object_reader};
use budlum_core::bud::video::VideoFolder;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[path = "storage_camera.rs"]
pub(super) mod camera;
#[path = "storage_import.rs"]
pub(super) mod film_import;
#[path = "storage_text.rs"]
pub(super) mod text;

/// The most times a stream is played again for segments it deferred.
const MAX_PASSES: usize = 64;

/// The container a render writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum QrFormat {
    /// One PNG a picture in a directory.
    PngDir,
    /// One APNG that plays by itself.
    Apng,
    /// A frame stream file: the frames as bytes.
    Frames,
}

impl QrFormat {
    const fn kind(self) -> ContainerKind {
        match self {
            Self::PngDir => ContainerKind::PngDir,
            Self::Apng => ContainerKind::Apng,
            Self::Frames => ContainerKind::Frames,
        }
    }
}

/// How pictures are rastered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum QrRaster {
    /// 8 bit RGB at 4 pixels a module: for a screen and a camera.
    Screen,
    /// 1 pixel a module, 1 bit grey or a 4 bit palette: the fewest bytes.
    Dense,
}

/// The profile frames are cut under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Optical {
    /// The record's profile: the frames are the object's own symbols.
    P0,
    /// A derived optical profile: the object is reframed for a camera; the
    /// object and its record do not change.
    P1(OpticalProfile),
    /// The object's own symbols in glyph pictures or a reference session.
    Camera(camera::Camera),
}

/// Parse `p0`, `p1`, `p1:<qr version>,<symbol bytes>,<fps>`, `p2-<candidate>`
/// or `reference[:<cell px>]`.
pub(super) fn parse_optical(s: &str) -> Result<Optical, String> {
    match s {
        "p0" => return Ok(Optical::P0),
        "p1" => return Ok(Optical::P1(OpticalProfile::P1_DEFAULT)),
        _ => {}
    }
    if let Some(camera) = camera::parse(s) {
        return Ok(Optical::Camera(camera));
    }
    let rest = s
        .strip_prefix("p1:")
        .ok_or("--optical is p0, p1, p1:<version>,<symbol>,<fps>, p2-a to p2-f, reference or reference:<cell px>")?;
    let parts: Vec<&str> = rest.split(',').collect();
    let [v, sym, fps] = parts.as_slice() else {
        return Err("--optical p1 takes <version>,<symbol>,<fps>".into());
    };
    let profile = OpticalProfile {
        qr_version: v.parse().map_err(|_| "QR version")?,
        symbol_size: sym.parse().map_err(|_| "symbol size")?,
        fps: fps.parse().map_err(|_| "fps")?,
        ..OpticalProfile::P1_DEFAULT
    };
    if !profile.is_valid() {
        return Err("P1 is QR version 25 to 30, 550 to 900 byte symbols, 10 to 30 fps".into());
    }
    Ok(Optical::P1(profile))
}

/// Parse `AxB` tiles.
pub(super) fn parse_tiles(s: &str) -> Result<(u8, u8), String> {
    let (a, b) = s.split_once('x').ok_or("--tiles is AxB, as 4x4")?;
    let a: u8 = a.parse().map_err(|_| "tiles across")?;
    let b: u8 = b.parse().map_err(|_| "tiles down")?;
    if !(1..=4).contains(&a) || !(1..=4).contains(&b) {
        return Err("each side has 1 to 4 tiles".into());
    }
    Ok((a, b))
}

/// Parse `1` or `3` planes.
pub(super) fn parse_planes(s: &str) -> Result<u8, String> {
    match s {
        "1" => Ok(1),
        "3" => Ok(3),
        _ => Err("--planes is 1 or 3".into()),
    }
}

/// How an object is presented.
#[derive(Debug, Clone, Copy)]
pub(super) struct Presentation {
    pub(super) format: QrFormat,
    pub(super) raster: QrRaster,
    pub(super) planes: u8,
    pub(super) tiles: (u8, u8),
    pub(super) optical: Optical,
    pub(super) repair: u32,
    pub(super) self_contained: bool,
}

impl Presentation {
    /// One symbol a picture, for a screen and a camera.
    pub(super) const SCREEN: Self = Self {
        format: QrFormat::PngDir,
        raster: QrRaster::Screen,
        planes: 1,
        tiles: (1, 1),
        optical: Optical::P0,
        repair: 2,
        self_contained: false,
    };

    fn framing(&self, record_profile: &Profile) -> Profile {
        match self.optical {
            Optical::P0 | Optical::Camera(_) => *record_profile,
            Optical::P1(o) => o.as_ephemeral_profile(),
        }
    }

    fn layout(&self, framing: &Profile) -> Result<OpticalLayout, String> {
        let layout = OpticalLayout {
            planes: self.planes,
            tiles_x: self.tiles.0,
            tiles_y: self.tiles.1,
            module_px: match self.raster {
                QrRaster::Screen => 4,
                QrRaster::Dense => 1,
            },
            qr_version: framing.qr_version,
        };
        layout.validate().map_err(|e| e.to_string())?;
        Ok(layout)
    }

    const fn raster_kind(&self) -> RasterKind {
        match self.raster {
            QrRaster::Screen => RasterKind::Screen,
            QrRaster::Dense => RasterKind::Dense,
        }
    }
}

/// The frames an object of `object_len` bytes is cut into under `framing`
/// with `repair` repair frames a segment.
fn frame_count(object_len: u64, framing: &Profile, repair: u32) -> Result<u64, String> {
    let seg = Segmentation::new(object_len, framing).ok_or("the profile cannot code")?;
    let mut total = 0u64;
    for index in 0..seg.count() {
        let len = seg.len(index).ok_or("segmentation")?;
        let k = len.div_ceil(u64::from(framing.symbol_size)).max(1);
        total = total.saturating_add(k + u64::from(repair));
    }
    Ok(total)
}

/// Where a container of `commitment` is written in `dir`.
fn container_path(dir: &Path, commitment: &ObjectKey, kind: ContainerKind) -> PathBuf {
    dir.join(format!("{}.{}", hex::encode(commitment), kind.extension()))
}

/// The frame stream profile id: 0 for P0, 1 for a derived optical profile.
fn stream_profile_id(framing: &Profile) -> u16 {
    u16::from(*framing != Profile::P0)
}

/// The framing a symbol size names: P0's when it is P0's, else the
/// optical profile's (`k_max` is the same).
fn framing_for(symbol_size: usize) -> Result<Profile, String> {
    let symbol_size = u16::try_from(symbol_size).map_err(|_| "symbol size")?;
    if symbol_size == Profile::P0.symbol_size {
        return Ok(Profile::P0);
    }
    Ok(Profile {
        id: 0,
        qr_version: OpticalProfile::P1_DEFAULT.qr_version,
        symbol_size,
        fps: OpticalProfile::P1_DEFAULT.fps,
        k_max: OpticalProfile::P1_DEFAULT.k_max,
    })
}

/// Write the frames of an object read from `object` into one container at
/// `dest`. Returns the frames written and their video commitment, the
/// digest a reader of any container of the same frames recomputes.
pub(super) fn write_container(
    object: &mut dyn Read,
    object_len: u64,
    commitment: &ObjectKey,
    record_profile: &Profile,
    pres: &Presentation,
    dest: &Path,
) -> Result<(u64, [u8; 32]), String> {
    let framing = pres.framing(record_profile);
    let mut video = VideoFolder::new();
    let frames = frame_count(object_len, &framing, pres.repair)?;
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", dest.display());
    let camera = match pres.optical {
        Optical::Camera(c) if pres.format == QrFormat::PngDir => Some(c),
        Optical::Camera(_) => return Err("glyph pictures are written with --format png-dir".into()),
        Optical::P0 | Optical::P1(_) => None,
    };
    if camera.is_some() && pres.self_contained {
        return Err("--self-contained writes QR codes: leave --optical out".into());
    }
    let mut failure: Option<String> = None;
    let mut fail = |e: String| {
        failure = Some(e);
        FrameWireError::BadGeometry
    };
    let streamed = match pres.format {
        QrFormat::Frames => {
            let header = FrameStreamHeader {
                profile_id: stream_profile_id(&framing),
                symbol_size: framing.symbol_size,
                frame_count: frames,
                commitment: *commitment,
            };
            let file = create_private(dest)?;
            let mut w = FrameStreamWriter::new(BufWriter::new(file), header).map_err(|e| at(&e))?;
            let r = stream_object_frames(object, object_len, &framing, pres.repair, |f| {
                video.push(&f)?;
                w.push(&f).map_err(|e| fail(e.to_string()))
            });
            r.and_then(|_| w.finish().map(|_| ()).map_err(|e| fail(e.to_string())))
        }
        QrFormat::Apng => {
            let layout = pres.layout(&framing)?;
            let pictures = u32::try_from(pictures_for(frames, &layout))
                .map_err(|_| "too many pictures for one APNG")?;
            let file = create_private(dest)?;
            let mut w = ApngWriter::new(
                BufWriter::new(file),
                layout,
                pres.raster_kind(),
                framing.fps,
                pictures,
            )
            .map_err(|e| at(&e))?;
            let mut group: Vec<Vec<u8>> = Vec::with_capacity(layout.symbols());
            let r = stream_object_frames(object, object_len, &framing, pres.repair, |f| {
                video.push(&f)?;
                group.push(f.encode_wire());
                if group.len() == layout.symbols() {
                    w.push(&group).map_err(|e| fail(e.to_string()))?;
                    group.clear();
                }
                Ok(())
            });
            r.and_then(|_| {
                if !group.is_empty() {
                    w.push(&group).map_err(|e| fail(e.to_string()))?;
                }
                w.finish().map(|_| ()).map_err(|e| fail(e.to_string()))
            })
        }
        QrFormat::PngDir if camera.is_some() => {
            let camera = camera.ok_or("no camera profile")?;
            let mut drawer = camera::Drawer::new(camera, &framing, dest)?;
            let r = stream_object_frames(object, object_len, &framing, pres.repair, |f| {
                video.push(&f)?;
                drawer.push(f.encode_wire()).map_err(&mut fail)
            });
            r.and_then(|_| drawer.finish().map_err(&mut fail))
        }
        QrFormat::PngDir => {
            let layout = pres.layout(&framing)?;
            std::fs::create_dir_all(dest).map_err(|e| at(&e))?;
            let raster = pres.raster_kind();
            let mut group: Vec<Vec<u8>> = Vec::with_capacity(layout.symbols());
            let mut n = 0u64;
            let flush = |group: &mut Vec<Vec<u8>>, n: &mut u64| -> Result<(), String> {
                let png = render_png(&layout, raster, group).map_err(|e| e.to_string())?;
                let path = dest.join(format!("{n:06}.png"));
                std::fs::write(&path, png).map_err(|e| format!("{}: {e}", path.display()))?;
                *n += 1;
                group.clear();
                Ok(())
            };
            let r = stream_object_frames(object, object_len, &framing, pres.repair, |f| {
                video.push(&f)?;
                group.push(f.encode_wire());
                if group.len() == layout.symbols() {
                    flush(&mut group, &mut n).map_err(&mut fail)?;
                }
                Ok(())
            });
            r.and_then(|_| {
                if group.is_empty() {
                    Ok(())
                } else {
                    flush(&mut group, &mut n).map_err(&mut fail)
                }
            })
        }
    };
    match streamed {
        Ok(()) => {
            let video = video
                .finish()
                .map_err(|e| format!("video commitment: {e:?}"))?;
            Ok((frames, video))
        }
        Err(e) => Err(failure.unwrap_or_else(|| format!("framing: {e:?}"))),
    }
}

/// One container read a batch of frames at a time.
enum FrameSource {
    Dir {
        pictures: Vec<PathBuf>,
        next: usize,
        planes: u8,
    },
    Stream {
        path: PathBuf,
        reader: FrameStreamReader<BufReader<File>>,
    },
    Apng {
        path: PathBuf,
        reader: ApngReader<BufReader<File>>,
    },
}

fn open_buffered(path: &Path) -> Result<BufReader<File>, String> {
    Ok(BufReader::new(
        File::open(path).map_err(|e| format!("{}: {e}", path.display()))?,
    ))
}

/// The frames one picture holds: by direct sampling when it names its
/// layout, else through the detector, one channel a plane.
fn picture_frames(png: &[u8], planes: u8, meter: &mut Meter) -> Vec<BudFrame> {
    let slots = match read_png(png) {
        Ok(read) if read.layout.is_none() && planes == 3 => {
            detect_plane_frames(png, 3).unwrap_or_default()
        }
        Ok(read) => read.slots,
        Err(_) => Vec::new(),
    };
    slots
        .into_iter()
        .flatten()
        .filter_map(|wire| BudFrame::decode_wire(&wire, meter).ok())
        .collect()
}

fn pictures_in(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut pictures: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "png"))
        .collect();
    pictures.sort();
    Ok(pictures)
}

impl FrameSource {
    fn open(path: &Path, planes: u8) -> Result<Self, String> {
        if path.is_dir() {
            return Ok(Self::Dir {
                pictures: pictures_in(path)?,
                next: 0,
                planes,
            });
        }
        let mut head = vec![0u8; 4096];
        let got = open_buffered(path)?
            .read(&mut head)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        head.truncate(got);
        match recognize(&head) {
            Some(ContainerKind::Frames) => Ok(Self::Stream {
                path: path.to_path_buf(),
                reader: FrameStreamReader::new(open_buffered(path)?)
                    .map_err(|e| format!("{}: {e}", path.display()))?,
            }),
            Some(ContainerKind::Apng) => Ok(Self::Apng {
                path: path.to_path_buf(),
                reader: ApngReader::new(open_buffered(path)?)
                    .map_err(|e| format!("{}: {e}", path.display()))?,
            }),
            Some(ContainerKind::PngDir) => Ok(Self::Dir {
                pictures: vec![path.to_path_buf()],
                next: 0,
                planes,
            }),
            None => Err(format!("{}: not a frame container", path.display())),
        }
    }

    fn rewind(&mut self) -> Result<(), String> {
        match self {
            Self::Dir { next, .. } => *next = 0,
            Self::Stream { path, reader } => {
                *reader = FrameStreamReader::new(open_buffered(path)?)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
            Self::Apng { path, reader } => {
                *reader = ApngReader::new(open_buffered(path)?)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
        }
        Ok(())
    }

    /// The next batch of frames: one picture's, or one frame. `None` at
    /// the end. An unreadable picture is an empty batch: the fountain
    /// needs only enough.
    fn next_batch(&mut self, meter: &mut Meter) -> Result<Option<Vec<BudFrame>>, String> {
        match self {
            Self::Dir {
                pictures,
                next,
                planes,
            } => {
                let Some(path) = pictures.get(*next) else {
                    return Ok(None);
                };
                *next += 1;
                let png = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
                Ok(Some(picture_frames(&png, *planes, meter)))
            }
            Self::Stream { path, reader } => reader
                .next_frame(meter)
                .map(|f| f.map(|f| vec![f]))
                .map_err(|e| format!("{}: {e}", path.display())),
            Self::Apng { path, reader } => reader
                .next_frames(meter)
                .map_err(|e| format!("{}: {e}", path.display())),
        }
    }
}

/// Open a spool file readable by this user alone.
pub(super) fn open_spool(path: &Path) -> Result<File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// What a play read.
///
/// Convenience: the answer of `play_offline`, which `src/bin/support/storage_cli.rs` reports.
#[derive(Debug, Clone, Copy, Default)]
pub struct Played {
    pub(super) frames: u64,
    pub(super) object_len: u64,
}

/// Rebuild the object a container holds into `spool`, held to
/// `commitment` under `record_profile`. `object_len` is the record's when
/// a node answered.
fn assemble(
    path: &Path,
    planes: u8,
    object_len: Option<u64>,
    commitment: &ObjectKey,
    record_profile: &Profile,
    spool: &Path,
) -> Result<(File, Played), String> {
    if text::is_text(path) {
        // An object's text is one more view of it: its bytes, held to the
        // commitment its last line names, which must be the one asked for.
        let input = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let (file, read) = text::read_into(&mut BufReader::new(input), spool)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if read.commitment != *commitment || object_len.is_some_and(|l| l != read.object_len) {
            return Err(format!(
                "{}: the text carries another object",
                path.display()
            ));
        }
        return Ok((
            file,
            Played {
                frames: 0,
                object_len: read.object_len,
            },
        ));
    }
    let asm = collect(path, planes, object_len, spool)?;
    let frames = asm.frames_seen();
    let (file, object_len) = asm
        .finish(commitment, record_profile)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((file, Played { frames, object_len }))
}

/// The bytes of the small object a container holds, held to `commitment`.
pub(super) fn played_object(
    room: &Path,
    path: &Path,
    commitment: &ObjectKey,
) -> Result<Vec<u8>, String> {
    let spool = spool_path(room, "value", commitment);
    let guard = TempFile::new(&spool);
    let (mut file, played) = assemble(path, 1, None, commitment, &Profile::P0, &spool)?;
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let bytes = read_small_object(&mut file, played.object_len)?;
    drop(guard);
    Ok(bytes)
}

/// Draw the object of the bytes `bof` into `dest`.
#[cfg(test)]
pub(super) fn draw_object(
    bof: &[u8],
    commitment: &ObjectKey,
    dest: &Path,
    pres: &Presentation,
) -> Result<(), String> {
    let mut from = bof;
    write_container(
        &mut from,
        bof.len() as u64,
        commitment,
        &Profile::P0,
        pres,
        dest,
    )
    .map(|_| ())
}

/// Every frame a container holds, assembled into `spool`.
fn collect(
    path: &Path,
    planes: u8,
    object_len: Option<u64>,
    spool: &Path,
) -> Result<FrameAssembler<File>, String> {
    let mut source = FrameSource::open(path, planes)?;
    let mut target = Some(open_spool(spool)?);
    let mut asm: Option<FrameAssembler<File>> = None;
    let max_object_bytes = BudLimits::default().max_object_bytes;
    for _ in 0..MAX_PASSES {
        let before = asm.as_ref().map_or(0, FrameAssembler::segments_done);
        let mut deferred = false;
        source.rewind()?;
        loop {
            let mut meter = Meter::for_object(1 << 24);
            let Some(batch) = source.next_batch(&mut meter)? else {
                break;
            };
            for frame in batch {
                if asm.is_none() {
                    let framing = framing_for(frame.data.len())?;
                    let file = target.take().ok_or("spool")?;
                    asm = Some(
                        FrameAssembler::new(framing, object_len, max_object_bytes, file)
                            .map_err(|e| e.to_string())?,
                    );
                }
                let Some(a) = asm.as_mut() else { break };
                if a.push(frame).map_err(|e| e.to_string())? == Taken::Deferred {
                    deferred = true;
                }
            }
            if asm.as_ref().is_some_and(FrameAssembler::is_complete) {
                break;
            }
        }
        let after = asm.as_ref().map_or(0, FrameAssembler::segments_done);
        if !deferred || after == before || asm.as_ref().is_some_and(FrameAssembler::is_complete) {
            break;
        }
    }
    asm.ok_or_else(|| format!("{}: no frame read", path.display()))
}

/// A spool path under `dir` for `what` of `commitment`.
fn spool_path(dir: &Path, what: &str, commitment: &ObjectKey) -> PathBuf {
    dir.join(format!(
        ".bud-qr-{what}-{}-{}",
        hex::encode(commitment),
        std::process::id()
    ))
}

/// The container of `commitment` beside the others in `dir`, if any.
fn sibling(dir: &Path, commitment: &ObjectKey) -> Option<PathBuf> {
    [
        ContainerKind::Frames,
        ContainerKind::Apng,
        ContainerKind::PngDir,
    ]
    .into_iter()
    .map(|kind| container_path(dir, commitment, kind))
    .chain([dir.join(format!(
        "{}.{}",
        hex::encode(commitment),
        text::TEXT_EXTENSION
    ))])
    .find(|p| p.exists())
}

/// The verified bytes of `object`, read segment by segment from the
/// network into a new spool file at `spool`, rewound; and its record.
fn spool_object(
    s: &Session,
    object: &ObjectKey,
    spool: &Path,
) -> Result<(File, ObjectRecord), String> {
    let (record, seg) = s.record_of(object)?;
    let mut file = open_spool(spool)?;
    {
        let mut writer = BufWriter::new(&mut file);
        object_stream(&record, &mut writer, |segment| {
            s.fetch_segment(object, &seg, segment).map_err(|e| {
                budlum_core::bud::pipeline::PipelineError::Fountain(
                    budlum_core::bud::fountain::FountainError::Io(e),
                )
            })
        })
        .map_err(|e| format!("{}: {e:?}", hex::encode(object)))?;
        writer.flush().map_err(|e| e.to_string())?;
    }
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Ok((file, record))
}

/// Render `object` into `dir`: its own container, and with
/// `self_contained` every base's beside it.
pub(super) fn render(
    s: &Session,
    object: &ObjectKey,
    dir: &Path,
    pres: &Presentation,
) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut todo = vec![*object];
    let mut seen = BTreeSet::new();
    while let Some(key) = todo.pop() {
        if !seen.insert(key) {
            continue;
        }
        let spool = spool_path(&s.state_dir, "render", &key);
        let guard = TempFile::new(&spool);
        let (mut file, record) = spool_object(s, &key, &spool)?;
        if pres.self_contained {
            if let Some(base) = record.reference.base {
                todo.push(base);
            }
            if record.reference.map.is_some() {
                todo.extend(s.map_bases(&key)?);
            }
        }
        let dest = if key == *object && !pres.self_contained && pres.format == QrFormat::PngDir {
            dir.to_path_buf()
        } else {
            container_path(dir, &key, pres.format.kind())
        };
        let (frames, video) = write_container(
            &mut BufReader::new(&mut file),
            record.object_len,
            &key,
            &record.profile,
            pres,
            &dest,
        )?;
        drop(guard);
        println!(
            "{frames} frames of {} in {} (video commitment {})",
            hex::encode(key),
            dest.display(),
            hex::encode(video)
        );
    }
    Ok(())
}

/// The object `object` rebuilt from its container beside the played one,
/// when there is one: its spool file and its guard.
pub(super) fn local_object(
    s: &Session,
    object: &ObjectKey,
    record: &ObjectRecord,
) -> Result<Option<(File, TempFile)>, String> {
    let Some(dir) = s.local.borrow().clone() else {
        return Ok(None);
    };
    let Some(path) = sibling(&dir, object) else {
        return Ok(None);
    };
    let spool = spool_path(&s.state_dir, "object", object);
    let guard = TempFile::new(&spool);
    let (file, _) = assemble(
        &path,
        1,
        Some(record.object_len),
        object,
        &record.profile,
        &spool,
    )?;
    Ok(Some((file, guard)))
}

/// The content of `object` from its rebuilt bytes in `file`, opened the
/// way a network view opens it.
pub(super) fn view_local(
    s: &Session,
    object: &ObjectKey,
    record: &ObjectRecord,
    key: Option<&ContentKey>,
    mut file: File,
    out: &mut dyn Write,
) -> Result<u64, String> {
    if record.codec == bud_codec::QRV {
        return s.view_played_file((object, record), key, &mut file, out);
    }
    if record.reference.map.is_some() {
        return s.view_map(object, record, key, Some(&mut file), out);
    }
    if let Some(base) = record.reference.base {
        let bytes = read_small_object(&mut file, record.object_len)?;
        let (base_record, _) = s.record_of(&base)?;
        let content =
            if budlum_core::bud::client::derivative_base_in_memory(base_record.content_id.len) {
                let mut base_content = Vec::new();
                s.view_to(&base, None, &mut base_content)?;
                let mut at = base_content.as_slice();
                view_derived_object_at(record, &bytes, &mut at, base_record.content_id.digest)
            } else {
                let spool = spool_path(&s.state_dir, "base", &base);
                let guard = TempFile::new(&spool);
                s.view_into(&base, None, &spool)?;
                let mut at = FileBase::open(&spool)?;
                let r =
                    view_derived_object_at(record, &bytes, &mut at, base_record.content_id.digest);
                drop(at);
                drop(guard);
                r
            }
            .map_err(|e| format!("{e:?}"))?;
        out.write_all(&content).map_err(|e| e.to_string())?;
        return u64::try_from(content.len()).map_err(|e| e.to_string());
    }
    if record.content_id.kind == ContentIdKind::Sealed {
        return s.view_played_file((object, record), key, &mut file, out);
    }
    view_object_reader(record, key, &mut BufReader::new(file), out).map_err(|e| format!("{e:?}"))
}

/// A derivative's object bytes: one base-codec block and its header.
fn read_small_object(file: &mut File, object_len: u64) -> Result<Vec<u8>, String> {
    let bound = bud_codec::MAX_BLOCK_BYTES.saturating_mul(2) + (1 << 20);
    if object_len > bound {
        return Err("a derivative is one block; this object is longer".into());
    }
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Play the container at `path` back into the content of `object`, to
/// `out`, the way `get` writes it.
pub(super) fn play(
    s: &Session,
    object: &ObjectKey,
    key: Option<&ContentKey>,
    path: &Path,
    planes: u8,
    out: &Path,
) -> Result<(), String> {
    let (record, _) = s.record_of(object)?;
    *s.local.borrow_mut() = path.parent().map(Path::to_path_buf);
    let spool = spool_path(&s.state_dir, "play", object);
    let guard = TempFile::new(&spool);
    let (file, played) = assemble(
        path,
        planes,
        Some(record.object_len),
        object,
        &record.profile,
        &spool,
    )?;
    let len = write_out(out, |w| view_local(s, object, &record, key, file, w))?;
    drop(guard);
    println!(
        "{} frames read, {len} bytes to {}",
        played.frames,
        out.display()
    );
    Ok(())
}

/// Write to a `.part` file beside `out`, renamed to `out` once `fill`
/// succeeds.
fn write_out<F>(out: &Path, fill: F) -> Result<u64, String>
where
    F: FnOnce(&mut dyn Write) -> Result<u64, String>,
{
    let mut part = out.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    let guard = TempFile::new(&part);
    let mut writer = BufWriter::new(create_private(&part)?);
    let len = fill(&mut writer)?;
    writer.flush().map_err(|e| e.to_string())?;
    drop(writer);
    std::fs::rename(&part, out).map_err(|e| format!("{}: {e}", out.display()))?;
    guard.keep();
    Ok(len)
}

/// The containers beside an offline play, by the content digest of what
/// they hold.
struct OfflineIndex {
    dir: PathBuf,
    spool_dir: PathBuf,
    by_digest: Option<BTreeMap<[u8; 32], (ObjectKey, PathBuf)>>,
    nesting: super::Nesting,
    /// The containers being opened: a video never leans on itself.
    opening: Vec<ObjectKey>,
}

impl OfflineIndex {
    fn new(dir: &Path, spool_dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            spool_dir: spool_dir.to_path_buf(),
            by_digest: None,
            nesting: super::Nesting::default(),
            opening: Vec::new(),
        }
    }

    /// Every container named `<commitment hex>.<extension>` in the
    /// directory, rebuilt once to read the content digest its header names.
    fn entries(&mut self) -> Result<&BTreeMap<[u8; 32], (ObjectKey, PathBuf)>, String> {
        if self.by_digest.is_none() {
            let mut map = BTreeMap::new();
            let rd =
                std::fs::read_dir(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
            for entry in rd.filter_map(Result::ok) {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let Some(stem) = name.split('.').next() else {
                    continue;
                };
                let Ok(bytes) = hex::decode(stem) else {
                    continue;
                };
                let Ok(commitment) = <ObjectKey>::try_from(bytes.as_slice()) else {
                    continue;
                };
                let spool = spool_path(&self.spool_dir, "index", &commitment);
                let guard = TempFile::new(&spool);
                let Ok((mut file, _)) = assemble(&path, 1, None, &commitment, &Profile::P0, &spool)
                else {
                    continue;
                };
                if let Ok(header) = read_header(&mut file) {
                    map.insert(header.content_digest, (commitment, path));
                }
                drop(guard);
            }
            self.by_digest = Some(map);
        }
        self.by_digest.as_ref().ok_or_else(|| "index".to_owned())
    }

    fn find(&mut self, digest: &[u8; 32]) -> Result<(ObjectKey, PathBuf), String> {
        self.entries()?.get(digest).cloned().ok_or_else(|| {
            format!(
                "no container beside the played one holds content {}",
                hex::encode(digest)
            )
        })
    }

    /// The content a QR video calls `name`, opened into a file from the
    /// container that holds it.
    fn content_named(
        &mut self,
        name: &budlum_core::bud::film::FilmName,
    ) -> Result<(PathBuf, TempFile), String> {
        let all: Vec<(ObjectKey, PathBuf)> = self.entries()?.values().cloned().collect();
        let spool_dir = self.spool_dir.clone();
        for (key, container) in all {
            if self.opening.contains(&key) {
                continue;
            }
            let object = spool_path(&spool_dir, "named-object", &key);
            let _object_guard = TempFile::new(&object);
            let path = spool_path(&spool_dir, "named", &key);
            let guard = TempFile::new(&path);
            let Ok((file, played)) = assemble(&container, 1, None, &key, &Profile::P0, &object)
            else {
                continue;
            };
            self.opening.push(key);
            let opened = open_spool(&path).and_then(|f| {
                let mut w = Naming {
                    out: BufWriter::new(f),
                    hasher: budlum_core::bud::film::VideoHasher::new(),
                };
                open_offline(self, file, played.object_len, &key, &mut w)?;
                w.out.flush().map_err(|e| e.to_string())?;
                Ok(w.hasher.name())
            });
            self.opening.pop();
            if opened.is_ok_and(|n| n == *name) {
                return Ok((path, guard));
            }
        }
        Err(format!(
            "the video leans on {}, and no container beside it holds that",
            hex::encode(name)
        ))
    }

    fn by_key(&mut self, key: &ObjectKey) -> Result<([u8; 32], PathBuf), String> {
        self.entries()?
            .iter()
            .find(|(_, (k, _))| k == key)
            .map(|(d, (_, p))| (*d, p.clone()))
            .ok_or_else(|| format!("no container beside the played one is {}", hex::encode(key)))
    }
}

/// Writes a content and takes its name as it passes.
struct Naming {
    out: BufWriter<File>,
    hasher: budlum_core::bud::film::VideoHasher,
}

impl Write for Naming {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out.write_all(buf)?;
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

fn read_header(file: &mut File) -> Result<Header, String> {
    let mut head = Vec::new();
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Read::by_ref(file)
        .take(4096)
        .read_to_end(&mut head)
        .map_err(|e| e.to_string())?;
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Header::decode_prefix(&head)
        .map(|(h, _)| h)
        .map_err(|e| format!("{e:?}"))
}

/// Bases read from the containers beside an offline play.
struct OfflineViewer<'i> {
    index: &'i mut OfflineIndex,
}

impl BaseViewer for OfflineViewer<'_> {
    fn digest(&mut self, key: &ObjectKey) -> Result<[u8; 32], String> {
        Ok(self.index.by_key(key)?.0)
    }

    fn view(
        &mut self,
        key: &ObjectKey,
        _content_key: Option<&ContentKey>,
        out: &mut dyn Write,
    ) -> Result<u64, String> {
        let (_, path) = self.index.by_key(key)?;
        let spool_dir = self.index.spool_dir.clone();
        let spool = spool_path(&spool_dir, "base", key);
        let guard = TempFile::new(&spool);
        let (file, played) = assemble(&path, 1, None, key, &Profile::P0, &spool)?;
        let len = open_offline(self.index, file, played.object_len, key, out);
        drop(guard);
        len
    }
}

/// The content of an object whose bytes, held to `commitment`, are in
/// `file`, with no node: what its header names is all there is. A sealed
/// object needs its catalog key and so a node.
fn open_offline(
    index: &mut OfflineIndex,
    mut file: File,
    object_len: u64,
    commitment: &ObjectKey,
    out: &mut dyn Write,
) -> Result<u64, String> {
    let _nested = index.nesting.enter()?;
    let header = read_header(&mut file)?;
    if header.is_sealed() {
        return Err("a sealed object opens with its catalog key: play it without --offline".into());
    }
    let record = ObjectRecord {
        content_id: ContentId {
            kind: ContentIdKind::Public,
            digest: header.content_digest,
            len: header.content_len,
        },
        object_len,
        commitment: *commitment,
        profile: Profile::P0,
        codec: header.codec,
        symbols_per_segment: 0,
        segments_root: [0u8; 32],
        reference: budlum_core::bud::reference::ReferenceFields::default(),
        class: Default::default(),
        placement_rule: 1,
        tail_symbols: 0,
    };
    if header.codec == bud_codec::QRV {
        return play_film_offline(index, &record, file, out);
    }
    if header.codec == bud_codec::REFERENCE_MAP {
        let digests = map_digests_of_object(&mut file)?;
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let keys = digests
            .iter()
            .map(|d| index.find(d).map(|(k, _)| k))
            .collect::<Result<Vec<_>, _>>()?;
        let spool_dir = index.spool_dir.clone();
        let mut viewer = OfflineViewer { index };
        let mut readers = SpooledBases::new(&mut viewer, keys, digests, None, &spool_dir)
            .map_err(|e| e.to_string())?;
        return composite::rebuild_public_map(&mut file, &header.content_digest, &mut readers, out)
            .map_err(|e| e.to_string());
    }
    if let Some(base_digest) = header.base {
        let bytes = read_small_object(&mut file, object_len)?;
        let (base_key, base_path) = index.find(&base_digest)?;
        let spool_dir = index.spool_dir.clone();
        let object_spool = spool_path(&spool_dir, "base-object", &base_key);
        let object_guard = TempFile::new(&object_spool);
        let (base_file, played) =
            assemble(&base_path, 1, None, &base_key, &Profile::P0, &object_spool)?;
        let content_spool = spool_path(&spool_dir, "base-content", &base_key);
        let content_guard = TempFile::new(&content_spool);
        {
            let mut w = BufWriter::new(open_spool(&content_spool)?);
            open_offline(index, base_file, played.object_len, &base_key, &mut w)?;
            w.flush().map_err(|e| e.to_string())?;
        }
        drop(object_guard);
        let mut at = FileBase::open(&content_spool)?;
        let content = view_derived_object_at(&record, &bytes, &mut at, base_digest)
            .map_err(|e| format!("{e:?}"))?;
        drop(at);
        drop(content_guard);
        out.write_all(&content).map_err(|e| e.to_string())?;
        return u64::try_from(content.len()).map_err(|e| e.to_string());
    }
    view_object_reader(&record, None, &mut BufReader::new(file), out).map_err(|e| format!("{e:?}"))
}

/// The content of a QR video with no node: what its cover names is looked
/// for among the containers beside it, by the name of what each holds.
fn play_film_offline(
    index: &mut OfflineIndex,
    record: &ObjectRecord,
    file: File,
    out: &mut dyn Write,
) -> Result<u64, String> {
    use budlum_core::bud::film_process::{cover_of, Machine};
    use budlum_core::bud::stream::{view_object_reader_or_film, Seen};
    let spool_dir = index.spool_dir.clone();
    let film = spool_path(&spool_dir, "film", &record.commitment);
    let _film_guard = TempFile::new(&film);
    let seen = {
        let mut w = BufWriter::new(open_spool(&film)?);
        let seen = view_object_reader_or_film(record, None, &mut BufReader::new(file), &mut w)
            .map_err(|e| format!("{e:?}"))?;
        w.flush().map_err(|e| e.to_string())?;
        seen
    };
    let Seen::Film(held) = seen else {
        return Err("the object changed its codec".into());
    };
    let cover = cover_of(&film).map_err(|e| e.to_string())?;
    let mut hold = Vec::new();
    let mut files = Vec::new();
    index.opening.push(record.commitment);
    for name in &cover.sources {
        let (path, guard) = index.content_named(name)?;
        files.push(path);
        hold.push(guard);
    }
    index.opening.pop();
    let content = spool_path(&spool_dir, "film-content", &record.commitment);
    let _content_guard = TempFile::new(&content);
    Machine::find()
        .and_then(|m| m.play(&film, held.content_len, &files, &content))
        .map_err(|e| e.to_string())?;
    let mut played = File::open(&content).map_err(|e| e.to_string())?;
    let len = held
        .accept(&mut played)
        .map_err(|_| "the QR video plays another content than its object names".to_owned())?;
    played.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    std::io::copy(&mut played, out).map_err(|e| e.to_string())?;
    Ok(len)
}

/// Play `path` into `out` with no node, held to `expect`.
pub(super) fn play_offline(
    spool_dir: &Path,
    path: &Path,
    planes: u8,
    expect: &ObjectKey,
    out: &Path,
) -> Result<Played, String> {
    let spool = spool_path(spool_dir, "play", expect);
    let guard = TempFile::new(&spool);
    let (file, played) = assemble(path, planes, None, expect, &Profile::P0, &spool)?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut index = OfflineIndex::new(dir, spool_dir);
    write_out(out, |w| {
        open_offline(&mut index, file, played.object_len, expect, w)
    })?;
    drop(guard);
    Ok(played)
}

/// Read every picture of `dir` and report what a camera got: per layout
/// the slots read, the repeats, and per segment the symbols still missing.
pub(super) fn score(dir: &Path, planes: u8) -> Result<(), String> {
    let pictures = pictures_in(dir)?;
    let mut slots = 0u64;
    let mut read = 0u64;
    let mut repeats = 0u64;
    let mut seen: BTreeSet<(u64, u32)> = BTreeSet::new();
    let mut per_segment: BTreeMap<u64, (u32, u64)> = BTreeMap::new();
    let mut layouts: BTreeSet<String> = BTreeSet::new();
    for path in &pictures {
        let png = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut meter = Meter::for_object(1 << 24);
        let found = match read_png(&png) {
            Ok(r) => {
                let label = r.layout.map_or_else(
                    || format!("detector, {planes} plane(s)"),
                    |l| {
                        format!(
                            "{} plane(s) {}x{} tiles, {} px a module, version {}",
                            l.planes, l.tiles_x, l.tiles_y, l.module_px, l.qr_version
                        )
                    },
                );
                layouts.insert(label);
                let n = r.layout.map_or(u64::from(planes), |l| l.symbols() as u64);
                slots += n;
                picture_frames(&png, planes, &mut meter)
            }
            Err(_) => {
                slots += u64::from(planes);
                Vec::new()
            }
        };
        for frame in found {
            read += 1;
            if !seen.insert((frame.segment, frame.esi)) {
                repeats += 1;
                continue;
            }
            let entry = per_segment
                .entry(frame.segment)
                .or_insert((frame.source_symbols, 0));
            entry.1 += 1;
        }
    }
    let pct = (read * 100).checked_div(slots).unwrap_or(0);
    println!(
        "{} pictures, {read} of {slots} slots read ({pct}%), {repeats} repeats",
        pictures.len()
    );
    for layout in &layouts {
        println!("layout: {layout}");
    }
    for (segment, (k, distinct)) in &per_segment {
        let missing = u64::from(*k).saturating_sub(*distinct);
        println!("segment {segment}: {distinct} distinct of k = {k}, missing {missing}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::bud::bof1::Object;
    use budlum_core::bud::composite::{map_over, MapChild};
    use budlum_core::bud::segment::commit_object;

    /// A public object with the raw codec, built the way the chain checks it.
    fn raw_object(content: &[u8]) -> Object {
        Object::public_coded(budlum_core::bud::bof1::CODEC_RAW, content.to_vec(), content)
            .expect("raw content")
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bud-qr-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn content(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Write `object` into `dir` as `<commitment>.<ext>`; its commitment.
    fn put(dir: &Path, object: &Object, pres: &Presentation) -> ObjectKey {
        let bytes = object.encode().unwrap();
        let commitment = commit_object(&bytes, &Profile::P0).unwrap();
        let dest = container_path(dir, &commitment, pres.format.kind());
        write_container(
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &commitment,
            &Profile::P0,
            pres,
            &dest,
        )
        .unwrap();
        commitment
    }

    const FRAMES: Presentation = Presentation {
        format: QrFormat::Frames,
        raster: QrRaster::Screen,
        planes: 1,
        tiles: (1, 1),
        optical: Optical::P0,
        repair: 1,
        self_contained: true,
    };

    #[test]
    fn offline_play_checks_the_expected_commitment() {
        let dir = temp_dir("offline");
        let text = content(1, 9_000);
        let object = raw_object(&text);
        let commitment = put(&dir, &object, &FRAMES);
        let path = container_path(&dir, &commitment, ContainerKind::Frames);
        // The frame stream is its header and four bytes of length a frame.
        let frames = frame_count(object.encode().unwrap().len() as u64, &Profile::P0, 1).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            52 + frames * (4 + 26 + 2911)
        );
        let out = dir.join("out.bin");
        play_offline(&dir, &path, 1, &commitment, &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), text);

        let wrong = dir.join("wrong.bin");
        let err = play_offline(&dir, &path, 1, &[0xAB; 32], &wrong).unwrap_err();
        assert!(err.contains("another object"), "{err}");
        assert!(!wrong.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_written_container_names_its_frames_video_commitment() {
        let dir = temp_dir("video");
        let object = raw_object(&content(3, 9_000));
        let bytes = object.encode().unwrap();
        let commitment = commit_object(&bytes, &Profile::P0).unwrap();
        let dest = container_path(&dir, &commitment, ContainerKind::Frames);
        let (_, video) = write_container(
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &commitment,
            &Profile::P0,
            &FRAMES,
            &dest,
        )
        .unwrap();
        // The same digest the object yields without any container.
        assert_eq!(
            video,
            budlum_core::bud::video_commitment(&object, &Profile::P0, FRAMES.repair).unwrap()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_derivative_plays_back_to_its_content_through_its_base() {
        let dir = temp_dir("derivative");
        let base = content(2, 20_000);
        let piece = base[3_000..7_000].to_vec();
        let payload =
            bud_codec::codecs::encode_with_base(bud_codec::codecs::DERIVATION, &piece, &base)
                .unwrap();
        let derivative =
            Object::public_derived(bud_codec::codecs::DERIVATION, payload, &piece, &base).unwrap();
        let apng = Presentation {
            format: QrFormat::Apng,
            raster: QrRaster::Dense,
            planes: 3,
            tiles: (2, 2),
            ..FRAMES
        };
        put(&dir, &raw_object(&base), &FRAMES);
        let main = put(&dir, &derivative, &apng);
        let out = dir.join("piece.bin");
        play_offline(
            &dir,
            &container_path(&dir, &main, ContainerKind::Apng),
            1,
            &main,
            &out,
        )
        .unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), piece);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The digests a header names are claims until the content is rebuilt, so
    /// a container can stand on itself. The play ends in a refusal.
    #[test]
    fn a_container_that_stands_on_itself_is_refused() {
        let dir = temp_dir("loop");
        let base = content(5, 4_000);
        let piece = base[1_000..3_000].to_vec();
        let payload =
            bud_codec::codecs::encode_with_base(bud_codec::codecs::DERIVATION, &piece, &base)
                .unwrap();
        let mut looped =
            Object::public_derived(bud_codec::codecs::DERIVATION, payload, &piece, &base).unwrap();
        looped.header.base = Some(looped.header.content_digest);
        let main = put(&dir, &looped, &FRAMES);
        let out = dir.join("loop.bin");
        let refused = play_offline(
            &dir,
            &container_path(&dir, &main, ContainerKind::Frames),
            1,
            &main,
            &out,
        )
        .unwrap_err();
        assert!(refused.contains("stand on one another"), "{refused}");
        assert!(!out.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_self_contained_directory_plays_without_the_network() {
        let dir = temp_dir("map");
        let first = content(3, 5_000);
        let second = content(4, 7_000);
        let dense = Presentation {
            format: QrFormat::PngDir,
            raster: QrRaster::Dense,
            planes: 1,
            tiles: (2, 1),
            ..FRAMES
        };
        let a = put(&dir, &raw_object(&first), &dense);
        let b = put(&dir, &raw_object(&second), &FRAMES);
        let plan = map_over(&[
            MapChild {
                key: a,
                digest: ContentId::public(&first).digest,
                len: first.len() as u64,
                own: true,
            },
            MapChild {
                key: b,
                digest: ContentId::public(&second).digest,
                len: second.len() as u64,
                own: true,
            },
        ])
        .unwrap();
        let whole = [first.as_slice(), second.as_slice()].concat();
        let map = Object::public_map(plan.payload, ContentId::public(&whole)).unwrap();
        let main = put(&dir, &map, &FRAMES);
        let out = dir.join("whole.bin");
        // No node is named anywhere: the play reads the directory alone.
        play_offline(
            &dir,
            &container_path(&dir, &main, ContainerKind::Frames),
            1,
            &main,
            &out,
        )
        .unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), whole);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn qr_options_parse_and_refuse() {
        assert_eq!(parse_tiles("4x4"), Ok((4, 4)));
        assert!(parse_tiles("5x1").is_err());
        assert_eq!(parse_planes("3"), Ok(3));
        assert!(parse_planes("2").is_err());
        assert_eq!(parse_optical("p0"), Ok(Optical::P0));
        assert!(matches!(parse_optical("p1:25,700,20"), Ok(Optical::P1(_))));
        assert!(parse_optical("p1:41,700,20").is_err());
    }
}
