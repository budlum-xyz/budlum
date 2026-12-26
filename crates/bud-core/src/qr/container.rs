//! Containers for an object's frames.
//!
//! | Container | What it holds |
//! | --- | --- |
//! | PNG directory | `000000.png`, `000001.png`, ... one picture each |
//! | APNG | one file that plays by itself: `acTL`, then `fcTL` and `IDAT` or `fdAT` per picture |
//! | Frame stream | the frames as bytes; the symbols are drawn where they are shown |
//!
//! A frame stream file is
//!
//! ```text
//! file   = magic[8] = "BUDFRMS1"
//!          profile_id   u16 little endian
//!          symbol_size  u16 little endian
//!          frame_count  u64 little endian
//!          commitment   [32]            ; hint only, checked at the end
//!          record*
//! record = wire_len u32 little endian
//!          wire[wire_len]               ; one frame wire: 26 + symbol bytes
//! ```
//!
//! Writers and readers hold one frame or one picture at a time. A reader
//! knows the container from its first bytes. Nothing here is trusted: every
//! frame is parsed under a meter and the rebuilt object is held to its
//! commitment by the assembler.

use super::layout::{read_png, render_png, LayoutError, OpticalLayout, RasterKind};
use crate::frame::{BudFrame, BUD_FRAME_HEADER_LEN};
use crate::meter::Meter;
use std::io::{Read, Write};

/// The first bytes of a frame stream file.
const FRAME_STREAM_MAGIC: [u8; 8] = *b"BUDFRMS1";

/// The frame stream header length: magic, profile, symbol size, frame count
/// and commitment.
const FRAME_STREAM_HEADER_LEN: usize = 8 + 2 + 2 + 8 + 32;

/// The PNG signature, which an APNG shares.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// The largest chunk an APNG reader takes: a picture at the side ceiling
/// in RGB with its filter bytes, deflated no worse than stored.
const MAX_APNG_CHUNK: u32 = 4 * 1024 * 1024;

/// A container kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    /// One picture per file in a directory.
    PngDir,
    /// One animated PNG.
    Apng,
    /// A frame stream file.
    Frames,
}

impl ContainerKind {
    /// The file extension a container of this kind is written with.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::PngDir => "png.d",
            Self::Apng => "apng",
            Self::Frames => "budfrms",
        }
    }
}

/// Why a container was refused.
///
/// Convenience: the refusal of the frame stream and APNG readers and writers, which `src/bin/support/storage_qr.rs` drives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerError {
    /// The first bytes are no container this module reads.
    UnknownMagic,
    /// The header or a record is malformed.
    Malformed(&'static str),
    /// A picture could not be drawn or read.
    Layout(LayoutError),
    /// The underlying reader or writer failed.
    Io(String),
}

impl std::fmt::Display for ContainerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownMagic => write!(f, "not a frame container"),
            Self::Malformed(what) => write!(f, "malformed container: {what}"),
            Self::Layout(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ContainerError {}

impl From<LayoutError> for ContainerError {
    fn from(e: LayoutError) -> Self {
        Self::Layout(e)
    }
}

fn io_err(e: &std::io::Error) -> ContainerError {
    ContainerError::Io(e.to_string())
}

/// `at + len`, or nothing when a 32-bit reader cannot hold it.
const fn after(at: usize, len: usize) -> Option<usize> {
    at.checked_add(len)
}

/// `bytes[at..at + len]`, or nothing outside them.
fn span(bytes: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    bytes.get(at..after(at, len)?)
}

/// The container a file's first bytes name: a frame stream by its magic,
/// an APNG by an `acTL` chunk ahead of its first `IDAT`, else a PNG (one
/// picture of a directory).
#[must_use]
pub fn recognize(head: &[u8]) -> Option<ContainerKind> {
    if head.starts_with(&FRAME_STREAM_MAGIC) {
        return Some(ContainerKind::Frames);
    }
    if !head.starts_with(&PNG_SIGNATURE) {
        return None;
    }
    let mut off = PNG_SIGNATURE.len();
    while let Some(len_bytes) = span(head, off, 4) {
        let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]);
        let kind = span(head, off.checked_add(4)?, 4)?;
        if kind == b"acTL" {
            return Some(ContainerKind::Apng);
        }
        if kind == b"IDAT" {
            return Some(ContainerKind::PngDir);
        }
        off = off
            .checked_add(12)?
            .checked_add(usize::try_from(len).ok()?)?;
    }
    Some(ContainerKind::PngDir)
}

/// The bytes a frame stream of `frames` frames of `symbol_size` bytes is.
#[must_use]
pub const fn frame_stream_len(frames: u64, symbol_size: u16) -> u64 {
    FRAME_STREAM_HEADER_LEN as u64 + frames * (4 + BUD_FRAME_HEADER_LEN as u64 + symbol_size as u64)
}

/// What a frame stream's header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameStreamHeader {
    /// The profile the frames are cut under (0 is P0; the optical profile
    /// is not registered and names no id of its own).
    pub profile_id: u16,
    /// The symbol size of every frame.
    pub symbol_size: u16,
    /// How many frames follow.
    pub frame_count: u64,
    /// The object commitment: a hint, held to the rebuilt object at the end.
    pub commitment: [u8; 32],
}

impl FrameStreamHeader {
    /// The header's bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; FRAME_STREAM_HEADER_LEN] {
        let mut out = [0u8; FRAME_STREAM_HEADER_LEN];
        let parts: [&[u8]; 5] = [
            &FRAME_STREAM_MAGIC,
            &self.profile_id.to_le_bytes(),
            &self.symbol_size.to_le_bytes(),
            &self.frame_count.to_le_bytes(),
            &self.commitment,
        ];
        let mut at = 0usize;
        for part in parts {
            if let Some(slot) = out.get_mut(at..at + part.len()) {
                slot.copy_from_slice(part);
            }
            at += part.len();
        }
        out
    }

    /// Parse a header.
    ///
    /// # Errors
    ///
    /// [`ContainerError::UnknownMagic`] or [`ContainerError::Malformed`].
    pub fn decode(bytes: &[u8; FRAME_STREAM_HEADER_LEN]) -> Result<Self, ContainerError> {
        if bytes.get(..8) != Some(FRAME_STREAM_MAGIC.as_slice()) {
            return Err(ContainerError::UnknownMagic);
        }
        let field = |from: usize, to: usize| bytes.get(from..to).unwrap_or_default();
        let mut u16b = [0u8; 2];
        u16b.copy_from_slice(field(8, 10));
        let profile_id = u16::from_le_bytes(u16b);
        u16b.copy_from_slice(field(10, 12));
        let symbol_size = u16::from_le_bytes(u16b);
        let mut u64b = [0u8; 8];
        u64b.copy_from_slice(field(12, 20));
        let frame_count = u64::from_le_bytes(u64b);
        let mut commitment = [0u8; 32];
        commitment.copy_from_slice(field(20, 52));
        if symbol_size == 0 {
            return Err(ContainerError::Malformed("symbol size"));
        }
        Ok(Self {
            profile_id,
            symbol_size,
            frame_count,
            commitment,
        })
    }
}

/// Writes a frame stream one frame at a time.
pub struct FrameStreamWriter<W: Write> {
    out: W,
    header: FrameStreamHeader,
    written: u64,
}

impl<W: Write> FrameStreamWriter<W> {
    /// Start a stream of `header.frame_count` frames.
    ///
    /// # Errors
    ///
    /// The writer's error.
    pub fn new(mut out: W, header: FrameStreamHeader) -> Result<Self, ContainerError> {
        out.write_all(&header.encode()).map_err(|e| io_err(&e))?;
        Ok(Self {
            out,
            header,
            written: 0,
        })
    }

    /// Write the next frame.
    ///
    /// # Errors
    ///
    /// [`ContainerError::Malformed`] for a frame of another symbol size or
    /// past the count, and the writer's error.
    pub fn push(&mut self, frame: &BudFrame) -> Result<(), ContainerError> {
        if frame.data.len() != usize::from(self.header.symbol_size) {
            return Err(ContainerError::Malformed("symbol size"));
        }
        if self.written >= self.header.frame_count {
            return Err(ContainerError::Malformed("frame count"));
        }
        let wire = frame.encode_wire();
        let len = u32::try_from(wire.len()).map_err(|_| ContainerError::Malformed("wire"))?;
        self.out
            .write_all(&len.to_le_bytes())
            .and_then(|()| self.out.write_all(&wire))
            .map_err(|e| io_err(&e))?;
        self.written += 1;
        Ok(())
    }

    /// Close the stream once every frame the header counts is written.
    ///
    /// # Errors
    ///
    /// [`ContainerError::Malformed`] for a short stream, and the writer's
    /// error.
    pub fn finish(mut self) -> Result<W, ContainerError> {
        if self.written != self.header.frame_count {
            return Err(ContainerError::Malformed("frame count"));
        }
        self.out.flush().map_err(|e| io_err(&e))?;
        Ok(self.out)
    }
}

/// Reads a frame stream one frame at a time.
pub struct FrameStreamReader<R: Read> {
    input: R,
    header: FrameStreamHeader,
    read: u64,
}

impl<R: Read> FrameStreamReader<R> {
    /// Read the header.
    ///
    /// # Errors
    ///
    /// [`ContainerError::UnknownMagic`], [`ContainerError::Malformed`], and
    /// the reader's error.
    pub fn new(mut input: R) -> Result<Self, ContainerError> {
        let mut head = [0u8; FRAME_STREAM_HEADER_LEN];
        input.read_exact(&mut head).map_err(|e| io_err(&e))?;
        Ok(Self {
            input,
            header: FrameStreamHeader::decode(&head)?,
            read: 0,
        })
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> &FrameStreamHeader {
        &self.header
    }

    /// The next frame, `None` after the last. A record whose wire is not a
    /// frame of the stream's symbol size ends the stream with an error.
    ///
    /// # Errors
    ///
    /// [`ContainerError::Malformed`] for a record of the wrong length or not
    /// a frame, and the reader's error.
    pub fn next_frame(&mut self, meter: &mut Meter) -> Result<Option<BudFrame>, ContainerError> {
        if self.read >= self.header.frame_count {
            return Ok(None);
        }
        let mut len = [0u8; 4];
        self.input.read_exact(&mut len).map_err(|e| io_err(&e))?;
        let want = BUD_FRAME_HEADER_LEN + usize::from(self.header.symbol_size);
        if usize::try_from(u32::from_le_bytes(len)).ok() != Some(want) {
            return Err(ContainerError::Malformed("record length"));
        }
        let mut wire = vec![0u8; want];
        self.input.read_exact(&mut wire).map_err(|e| io_err(&e))?;
        let frame =
            BudFrame::decode_wire(&wire, meter).map_err(|_| ContainerError::Malformed("frame"))?;
        self.read += 1;
        Ok(Some(frame))
    }
}

/// The pictures `frames` frames take under `layout`.
#[must_use]
pub const fn pictures_for(frames: u64, layout: &OpticalLayout) -> u64 {
    frames.div_ceil(layout.symbols() as u64)
}

/// One chunk of a PNG: its type and body.
type Chunk<'a> = ([u8; 4], &'a [u8]);

/// The chunks of a PNG, in order.
fn chunks(png: &[u8]) -> Result<Vec<Chunk<'_>>, ContainerError> {
    let mut out = Vec::new();
    let mut off = PNG_SIGNATURE.len();
    while off < png.len() {
        let len = span(png, off, 4).ok_or(ContainerError::Malformed("chunk"))?;
        let len = usize::try_from(u32::from_be_bytes([len[0], len[1], len[2], len[3]]))
            .map_err(|_| ContainerError::Malformed("chunk"))?;
        let mut kind = [0u8; 4];
        kind.copy_from_slice(
            after(off, 4)
                .and_then(|at| span(png, at, 4))
                .ok_or(ContainerError::Malformed("chunk"))?,
        );
        let body_at = after(off, 8).ok_or(ContainerError::Malformed("chunk"))?;
        let body = span(png, body_at, len).ok_or(ContainerError::Malformed("chunk"))?;
        out.push((kind, body));
        off = after(body_at, len)
            .and_then(|end| after(end, 4))
            .ok_or(ContainerError::Malformed("chunk"))?;
    }
    Ok(out)
}

/// Writes an APNG one picture at a time: every picture full size, dispose
/// and blend 0, shown `1 / fps` seconds.
pub struct ApngWriter<W: Write> {
    out: W,
    layout: OpticalLayout,
    raster: RasterKind,
    fps: u16,
    pictures: u32,
    written: u32,
    sequence: u32,
}

impl<W: Write> ApngWriter<W> {
    /// Start an APNG of `pictures` pictures of `layout`.
    ///
    /// # Errors
    ///
    /// A layout out of range, no pictures, and the writer's error.
    pub fn new(
        mut out: W,
        layout: OpticalLayout,
        raster: RasterKind,
        fps: u16,
        pictures: u32,
    ) -> Result<Self, ContainerError> {
        layout.validate()?;
        if pictures == 0 || fps == 0 {
            return Err(ContainerError::Malformed("no pictures"));
        }
        // The head is a blank picture's head with an acTL ahead of the data.
        let blank = render_png(&layout, raster, &[])?;
        out.write_all(&PNG_SIGNATURE).map_err(|e| io_err(&e))?;
        for (kind, body) in chunks(&blank)? {
            if &kind == b"IDAT" {
                let mut actl = Vec::with_capacity(8);
                actl.extend_from_slice(&pictures.to_be_bytes());
                actl.extend_from_slice(&0u32.to_be_bytes());
                write_raw_chunk(&mut out, *b"acTL", &actl)?;
                break;
            }
            write_raw_chunk(&mut out, kind, body)?;
        }
        Ok(Self {
            out,
            layout,
            raster,
            fps,
            pictures,
            written: 0,
            sequence: 0,
        })
    }

    /// Draw the next picture from frame wires in slot order.
    ///
    /// # Errors
    ///
    /// A picture past the count, a symbol the layout cannot draw, and the
    /// writer's error.
    pub fn push(&mut self, symbols: &[Vec<u8>]) -> Result<(), ContainerError> {
        if self.written >= self.pictures {
            return Err(ContainerError::Malformed("picture count"));
        }
        let png = render_png(&self.layout, self.raster, symbols)?;
        let mut fctl = Vec::with_capacity(26);
        fctl.extend_from_slice(&self.sequence.to_be_bytes());
        fctl.extend_from_slice(&self.layout.width_px().to_be_bytes());
        fctl.extend_from_slice(&self.layout.height_px().to_be_bytes());
        fctl.extend_from_slice(&0u32.to_be_bytes());
        fctl.extend_from_slice(&0u32.to_be_bytes());
        fctl.extend_from_slice(&1u16.to_be_bytes());
        fctl.extend_from_slice(&self.fps.to_be_bytes());
        fctl.push(0);
        fctl.push(0);
        write_raw_chunk(&mut self.out, *b"fcTL", &fctl)?;
        self.sequence += 1;
        for (kind, body) in chunks(&png)? {
            if &kind != b"IDAT" {
                continue;
            }
            if self.written == 0 {
                write_raw_chunk(&mut self.out, *b"IDAT", body)?;
            } else {
                let mut fdat = Vec::with_capacity(4 + body.len());
                fdat.extend_from_slice(&self.sequence.to_be_bytes());
                fdat.extend_from_slice(body);
                write_raw_chunk(&mut self.out, *b"fdAT", &fdat)?;
                self.sequence += 1;
            }
        }
        self.written += 1;
        Ok(())
    }

    /// Close the APNG once every picture is drawn.
    ///
    /// # Errors
    ///
    /// [`ContainerError::Malformed`] for a short APNG, and the writer's
    /// error.
    pub fn finish(mut self) -> Result<W, ContainerError> {
        if self.written != self.pictures {
            return Err(ContainerError::Malformed("picture count"));
        }
        write_raw_chunk(&mut self.out, *b"IEND", &[])?;
        self.out.flush().map_err(|e| io_err(&e))?;
        Ok(self.out)
    }
}

fn write_raw_chunk<W: Write>(
    out: &mut W,
    kind: [u8; 4],
    body: &[u8],
) -> Result<(), ContainerError> {
    let mut chunk = Vec::with_capacity(12 + body.len());
    super::png::write_chunk(&mut chunk, kind, body);
    out.write_all(&chunk).map_err(|e| io_err(&e))
}

/// Reads an APNG one picture at a time, each rebuilt as a standalone PNG
/// and read by direct sampling.
pub struct ApngReader<R: Read> {
    input: R,
    /// IHDR, layout chunk and palette: what every picture shares.
    head: Vec<([u8; 4], Vec<u8>)>,
    pictures: u32,
    done: u32,
    pending: Option<([u8; 4], Vec<u8>)>,
}

impl<R: Read> ApngReader<R> {
    /// Read the signature and the head up to the first frame control.
    ///
    /// # Errors
    ///
    /// [`ContainerError::UnknownMagic`] for a file that is not a PNG,
    /// [`ContainerError::Malformed`] for one with no `acTL`, and the
    /// reader's error.
    pub fn new(mut input: R) -> Result<Self, ContainerError> {
        let mut sig = [0u8; 8];
        input.read_exact(&mut sig).map_err(|e| io_err(&e))?;
        if sig != PNG_SIGNATURE {
            return Err(ContainerError::UnknownMagic);
        }
        let mut head = Vec::new();
        let mut pictures = None;
        let pending = loop {
            let (kind, body) = read_chunk(&mut input)?;
            match &kind {
                b"acTL" => {
                    let n = body.get(..4).ok_or(ContainerError::Malformed("acTL"))?;
                    pictures = Some(u32::from_be_bytes([n[0], n[1], n[2], n[3]]));
                }
                b"IHDR" | b"PLTE" | b"buDl" => head.push((kind, body)),
                b"fcTL" | b"IDAT" | b"IEND" => break (kind, body),
                _ => {}
            }
        };
        if head.first().map(|(k, _)| k) != Some(b"IHDR") {
            return Err(ContainerError::Malformed("IHDR"));
        }
        Ok(Self {
            input,
            head,
            pictures: pictures.ok_or(ContainerError::Malformed("acTL"))?,
            done: 0,
            pending: Some(pending),
        })
    }

    /// The pictures the APNG says it holds.
    #[must_use]
    pub const fn pictures(&self) -> u32 {
        self.pictures
    }

    /// The next picture's PNG bytes, `None` after the last.
    ///
    /// # Errors
    ///
    /// [`ContainerError::Malformed`] for a picture with no data, and the
    /// reader's error.
    fn next_picture(&mut self) -> Result<Option<Vec<u8>>, ContainerError> {
        if self.done >= self.pictures {
            return Ok(None);
        }
        // Skip to this picture's frame control.
        let mut chunk = match self.pending.take() {
            Some(c) => c,
            None => read_chunk(&mut self.input)?,
        };
        while &chunk.0 != b"fcTL" {
            if &chunk.0 == b"IEND" {
                return Err(ContainerError::Malformed("picture count"));
            }
            chunk = read_chunk(&mut self.input)?;
        }
        let mut data = Vec::new();
        loop {
            let (kind, body) = read_chunk(&mut self.input)?;
            match &kind {
                b"IDAT" => data.extend_from_slice(&body),
                b"fdAT" => data.extend_from_slice(body.get(4..).unwrap_or_default()),
                _ => {
                    self.pending = Some((kind, body));
                    break;
                }
            }
            if data.len() > MAX_APNG_CHUNK as usize {
                return Err(ContainerError::Malformed("picture too large"));
            }
        }
        if data.is_empty() {
            return Err(ContainerError::Malformed("picture data"));
        }
        let mut png = PNG_SIGNATURE.to_vec();
        for (kind, body) in &self.head {
            super::png::write_chunk(&mut png, *kind, body);
        }
        super::png::write_chunk(&mut png, *b"IDAT", &data);
        super::png::write_chunk(&mut png, *b"IEND", &[]);
        self.done += 1;
        Ok(Some(png))
    }

    /// The next picture's frames, `None` after the last.
    ///
    /// # Errors
    ///
    /// As `Self::next_picture`, and a picture that does not read.
    pub fn next_frames(
        &mut self,
        meter: &mut Meter,
    ) -> Result<Option<Vec<BudFrame>>, ContainerError> {
        let Some(png) = self.next_picture()? else {
            return Ok(None);
        };
        Ok(Some(
            read_png(&png)?
                .slots
                .into_iter()
                .flatten()
                .filter_map(|wire| BudFrame::decode_wire(&wire, meter).ok())
                .collect(),
        ))
    }
}

fn read_chunk<R: Read>(input: &mut R) -> Result<([u8; 4], Vec<u8>), ContainerError> {
    let mut head = [0u8; 8];
    input.read_exact(&mut head).map_err(|e| io_err(&e))?;
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    if len > MAX_APNG_CHUNK {
        return Err(ContainerError::Malformed("chunk too large"));
    }
    let mut kind = [0u8; 4];
    kind.copy_from_slice(head.get(4..8).unwrap_or_default());
    let mut body = vec![0u8; len as usize];
    input.read_exact(&mut body).map_err(|e| io_err(&e))?;
    let mut crc = [0u8; 4];
    input.read_exact(&mut crc).map_err(|e| io_err(&e))?;
    let mut both = Vec::with_capacity(4 + body.len());
    both.extend_from_slice(&kind);
    both.extend_from_slice(&body);
    if super::png::crc32_png(&both).to_be_bytes() != crc {
        return Err(ContainerError::Malformed("chunk crc"));
    }
    Ok((kind, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::frames_for_object_bytes;
    use crate::limits::Profile;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 5,
        symbol_size: 64,
        fps: 10,
        k_max: 8,
    };

    fn frames() -> Vec<BudFrame> {
        let object: Vec<u8> = (0u32..1_200).map(|i| (i * 17 % 251) as u8).collect();
        frames_for_object_bytes(&object, &SMALL, 2).unwrap()
    }

    #[test]
    fn a_frame_stream_is_the_frames_plus_four_bytes_each() {
        let frames = frames();
        let header = FrameStreamHeader {
            profile_id: 0,
            symbol_size: SMALL.symbol_size,
            frame_count: frames.len() as u64,
            commitment: [7u8; 32],
        };
        let mut w = FrameStreamWriter::new(Vec::new(), header).unwrap();
        for f in &frames {
            w.push(f).unwrap();
        }
        let bytes = w.finish().unwrap();
        assert_eq!(bytes.len() as u64, 52 + frames.len() as u64 * (4 + 26 + 64));
        assert_eq!(
            bytes.len() as u64,
            frame_stream_len(frames.len() as u64, 64)
        );
        let mut r = FrameStreamReader::new(bytes.as_slice()).unwrap();
        assert_eq!(r.header(), &header);
        let mut meter = Meter::for_object(1 << 20);
        let mut back = Vec::new();
        while let Some(f) = r.next_frame(&mut meter).unwrap() {
            back.push(f);
        }
        assert_eq!(back, frames);
        // A record of another length ends the stream with an error.
        let mut cut = bytes.clone();
        cut[FRAME_STREAM_HEADER_LEN] ^= 1;
        let mut r = FrameStreamReader::new(cut.as_slice()).unwrap();
        assert!(r.next_frame(&mut meter).is_err());
    }

    #[test]
    fn an_apng_plays_back_to_the_same_frames() {
        let frames = frames();
        let layout = OpticalLayout {
            planes: 3,
            tiles_x: 2,
            tiles_y: 1,
            module_px: 1,
            qr_version: 5,
        };
        let pictures = u32::try_from(pictures_for(frames.len() as u64, &layout)).unwrap();
        let mut w = ApngWriter::new(Vec::new(), layout, RasterKind::Dense, 10, pictures).unwrap();
        for group in frames.chunks(layout.symbols()) {
            let wires: Vec<Vec<u8>> = group.iter().map(BudFrame::encode_wire).collect();
            w.push(&wires).unwrap();
        }
        let apng = w.finish().unwrap();
        assert_eq!(recognize(&apng), Some(ContainerKind::Apng));
        let mut r = ApngReader::new(apng.as_slice()).unwrap();
        assert_eq!(r.pictures(), pictures);
        let mut meter = Meter::for_object(1 << 20);
        let mut back = Vec::new();
        while let Some(group) = r.next_frames(&mut meter).unwrap() {
            back.extend(group);
        }
        assert_eq!(back, frames);
    }

    #[test]
    fn a_container_is_recognized_by_its_magic() {
        let header = FrameStreamHeader {
            profile_id: 0,
            symbol_size: 64,
            frame_count: 0,
            commitment: [0u8; 32],
        };
        assert_eq!(recognize(&header.encode()), Some(ContainerKind::Frames));
        let png = render_png(&OpticalLayout::SCREEN, RasterKind::Screen, &[]).unwrap();
        assert_eq!(recognize(&png), Some(ContainerKind::PngDir));
        assert_eq!(recognize(b"not a container"), None);
        assert_eq!(
            FrameStreamHeader::decode(&[0u8; FRAME_STREAM_HEADER_LEN]).err(),
            Some(ContainerError::UnknownMagic)
        );
    }
}
