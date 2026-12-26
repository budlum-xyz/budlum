//! QR image -> optical frame bytes.
//!
//! The reading half of the presentation layer: a deterministic greyscale PNG
//! decoder and the `rqrr` grid reader. Only frame bytes come back; nothing here
//! is stored or carried on the network.

/// Errors of the optical frame reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpticalError {
    /// The PNG could not be decoded or held no QR grid.
    Decode(String),
}

impl std::fmt::Display for OpticalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decode(s) => write!(f, "qr optical decode: {s}"),
        }
    }
}

impl std::error::Error for OpticalError {}

/// Read the frame bytes of one QR PNG: the first grid the detector finds
/// in its first channel.
///
/// # Errors
///
/// `OpticalError::Decode` when the PNG is malformed or holds no readable grid.
pub fn png_to_optical_frame(png: &[u8]) -> Result<Vec<u8>, OpticalError> {
    let raster = decode_png_raster(png).map_err(OpticalError::Decode)?;
    detect_in_plane(&raster, 0).ok_or_else(|| OpticalError::Decode("no qr grid".into()))
}

/// The longest side of a photo this module reads, in pixels.
const LONGEST_PHOTO_SIDE: u32 = 8_192;

/// The bytes of every code the detector finds in a photo, a scan or a
/// screenshot saved as a PNG.
///
/// # Errors
///
/// `OpticalError::Decode` when the PNG is malformed or shows no readable
/// code.
pub fn read_photo(png: &[u8]) -> Result<Vec<Vec<u8>>, OpticalError> {
    let raster = decode_png_raster_within(png, LONGEST_PHOTO_SIDE).map_err(OpticalError::Decode)?;
    let found = detect_all(&raster, 0);
    if found.is_empty() {
        return Err(OpticalError::Decode("no qr grid".into()));
    }
    Ok(found)
}

/// Read a screenshot or camera picture of one symbol per colour plane
/// through the detector: each of the first `planes` channels is handed to
/// it as its own grey picture. A picture whose layout chunk names more than
/// one tile is refused: a tiled picture is read by direct sampling, never by
/// the detector.
///
/// # Errors
///
/// `OpticalError::Decode` for a malformed PNG, a plane count other than 1
/// or 3, or a tiled picture.
pub fn detect_plane_frames(png: &[u8], planes: u8) -> Result<Vec<Option<Vec<u8>>>, OpticalError> {
    if planes != 1 && planes != 3 {
        return Err(OpticalError::Decode("planes".into()));
    }
    let raster = decode_png_raster(png).map_err(OpticalError::Decode)?;
    if let Some(layout) = raster.layout {
        if layout.get(2).copied() != Some(1) || layout.get(3).copied() != Some(1) {
            return Err(OpticalError::Decode(
                "a tiled picture is read by direct sampling".into(),
            ));
        }
    }
    Ok((0..usize::from(planes))
        .map(|plane| detect_in_plane(&raster, plane))
        .collect())
}

fn detect_in_plane(raster: &Raster, plane: usize) -> Option<Vec<u8>> {
    detect(raster, plane, 1).into_iter().next().flatten()
}

fn detect_all(raster: &Raster, plane: usize) -> Vec<Vec<u8>> {
    detect(raster, plane, usize::MAX)
        .into_iter()
        .flatten()
        .collect()
}

/// What the first `most` codes of `plane` say; `None` for one that is found
/// and cannot be read.
fn detect(raster: &Raster, plane: usize, most: usize) -> Vec<Option<Vec<u8>>> {
    let w = raster.width;
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, raster.height, |x, y| {
        raster
            .rgb
            .get(y * w + x)
            .and_then(|px| px.get(plane))
            .copied()
            .unwrap_or(255)
    });
    img.detect_grids()
        .iter()
        .take(most)
        .map(|grid| {
            let mut data = Vec::new();
            grid.decode_to(&mut data).ok().map(|_| data)
        })
        .collect()
}

/// A decoded PNG: one red, green, blue triple per pixel, row-major, and the
/// layout chunk when the picture carries one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raster {
    /// Width in pixels.
    pub width: usize,
    /// Height in pixels.
    pub height: usize,
    /// Red, green, blue of each pixel; a grey pixel has three equal values.
    pub rgb: Vec<[u8; 3]>,
    /// The six bytes of the `buDl` chunk.
    pub layout: Option<[u8; 6]>,
}

impl Raster {
    /// Whether the pixel at `(x, y)` is dark in `plane`: channel below 128.
    #[must_use]
    pub fn is_dark(&self, x: usize, y: usize, plane: usize) -> bool {
        y.checked_mul(self.width)
            .and_then(|row| row.checked_add(x))
            .filter(|_| x < self.width)
            .and_then(|i| self.rgb.get(i))
            .and_then(|px| px.get(plane))
            .is_some_and(|v| *v < 128)
    }
}

/// What the IHDR names: width, height, bit depth, colour type.
type Ihdr = (u32, u32, u8, u8);

/// Bits per pixel of a supported depth and colour type: 8 bit grey, RGB,
/// grey and alpha, RGBA; 1 bit grey; 4 bit palette. 16 bit and interlaced
/// images are refused with an explicit error.
fn parse_png_ihdr(chunk_body: &[u8]) -> Result<Ihdr, String> {
    if chunk_body.len() != 13 {
        return Err("ihdr".into());
    }
    let depth = chunk_body.get(8).copied().unwrap_or(0);
    let color = chunk_body.get(9).copied().unwrap_or(0);
    bits_per_pixel(depth, color)?;
    if chunk_body.get(10).copied() != Some(0) || chunk_body.get(11).copied() != Some(0) {
        return Err("png method".into());
    }
    if chunk_body.get(12).copied() != Some(0) {
        return Err("png interlace".into());
    }
    let mut wb = [0u8; 4];
    let mut hb = [0u8; 4];
    wb.copy_from_slice(chunk_body.get(0..4).ok_or_else(|| "w".to_string())?);
    hb.copy_from_slice(chunk_body.get(4..8).ok_or_else(|| "h".to_string())?);
    Ok((u32::from_be_bytes(wb), u32::from_be_bytes(hb), depth, color))
}

fn bits_per_pixel(depth: u8, color: u8) -> Result<usize, String> {
    match (depth, color) {
        (8, 0) => Ok(8),
        (8, 2) => Ok(24),
        (8, 4) => Ok(16),
        (8, 6) => Ok(32),
        (1, 0) => Ok(1),
        (4, 3) => Ok(4),
        (8, _) | (1, _) | (4, _) => Err("png color type".into()),
        _ => Err("png bit depth".into()),
    }
}

fn next_png_chunk(png: &[u8], off: usize) -> Result<(&[u8], &[u8], usize), String> {
    let len_bytes = off
        .checked_add(4)
        .and_then(|end| png.get(off..end))
        .ok_or_else(|| "png len".to_string())?;
    let mut lb = [0u8; 4];
    lb.copy_from_slice(len_bytes);
    let len = u32::from_be_bytes(lb) as usize;
    let body_start = off.checked_add(8).ok_or("png chunk")?;
    let chunk_kind = png
        .get(body_start - 4..body_start)
        .ok_or_else(|| "png ty".to_string())?;
    let crc_end = body_start
        .checked_add(len)
        .and_then(|end| end.checked_add(4))
        .ok_or_else(|| "png chunk".to_string())?;
    let chunk_body = png
        .get(body_start..crc_end - 4)
        .ok_or_else(|| "png chunk".to_string())?;
    let crc_bytes = png
        .get(crc_end - 4..crc_end)
        .ok_or_else(|| "png chunk".to_string())?;
    // PNG CRC-32 (spec, ISO 3309) runs over type then data with no length
    // between them. This is a fixed external format, not a Budlum digest.
    let mut crc = flate2::Crc::new();
    crc.update(chunk_kind);
    crc.update(chunk_body);
    if crc.sum().to_be_bytes() != crc_bytes {
        return Err("png crc".into());
    }
    Ok((chunk_kind, chunk_body, crc_end))
}

/// The chunks a picture is made of, checked for grammar.
struct PngParts {
    ihdr: Ihdr,
    palette: Vec<[u8; 3]>,
    layout: Option<[u8; 6]>,
    idat: Vec<u8>,
}

fn read_png_parts(png: &[u8]) -> Result<PngParts, String> {
    if png.get(0..8) != Some([0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a].as_slice()) {
        return Err("png magic".into());
    }
    let mut off = 8usize;
    let mut ihdr: Option<Ihdr> = None;
    let mut palette: Option<Vec<[u8; 3]>> = None;
    let mut layout: Option<[u8; 6]> = None;
    let mut idat = Vec::new();
    let mut saw_idat = false;
    let mut idat_closed = false;
    let mut saw_iend = false;
    while off < png.len() {
        let (chunk_kind, chunk_body, next_off) = next_png_chunk(png, off)?;
        let len = chunk_body.len();
        off = next_off;
        // CRC-valid chunks still need a valid PNG grammar.
        let Some((_, _, depth, color)) = ihdr else {
            if chunk_kind != b"IHDR" {
                return Err("ihdr must be first".into());
            }
            ihdr = Some(parse_png_ihdr(chunk_body)?);
            continue;
        };
        if chunk_kind == b"IHDR" {
            return Err("ihdr".into());
        } else if chunk_kind == b"PLTE" {
            // Required for indexed colour, optional for truecolour, never
            // on grey. At most 2^depth entries for indexed colour.
            let entries_max = if color == 3 { 1usize << depth } else { 256 };
            if palette.is_some()
                || saw_idat
                || !matches!(color, 2 | 3 | 6)
                || len == 0
                || len > entries_max * 3
                || !len.is_multiple_of(3)
            {
                return Err("png palette placement".into());
            }
            palette = Some(
                chunk_body
                    .chunks_exact(3)
                    .map(|c| [c[0], c[1], c[2]])
                    .collect(),
            );
        } else if chunk_kind == super::png::LAYOUT_CHUNK.as_slice() {
            if layout.is_some() || saw_idat || len != 6 {
                return Err("png layout chunk".into());
            }
            let mut l = [0u8; 6];
            l.copy_from_slice(chunk_body);
            layout = Some(l);
        } else if chunk_kind == b"IDAT" {
            if idat_closed {
                return Err("png noncontiguous idat".into());
            }
            if color == 3 && palette.is_none() {
                return Err("png palette missing".into());
            }
            saw_idat = true;
            idat.extend_from_slice(chunk_body);
        } else if chunk_kind == b"IEND" {
            if len != 0 || !saw_idat || off != png.len() {
                return Err("png iend".into());
            }
            saw_iend = true;
            break;
        } else {
            if chunk_kind.first().is_none_or(|byte| byte & 0x20 == 0) {
                return Err("png unknown critical chunk".into());
            }
            if saw_idat {
                idat_closed = true;
            }
        }
    }
    if !saw_iend {
        return Err("png missing iend".into());
    }
    let ihdr = ihdr.ok_or("no ihdr")?;
    let palette = if ihdr.3 == 3 {
        palette.unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(PngParts {
        ihdr,
        palette,
        layout,
        idat,
    })
}

/// Decode a PNG this module reads into its pixels. Every chunk CRC is
/// checked, the side is bounded and the inflated size is the IHDR's.
///
/// # Errors
///
/// A message naming the refused part.
pub fn decode_png_raster(png: &[u8]) -> Result<Raster, String> {
    decode_png_raster_within(png, super::png::MAX_PNG_SIDE_PX)
}

/// [`decode_png_raster`] for a picture up to `max_side` pixels a side: a
/// photo is larger than anything the encoder here draws.
///
/// # Errors
///
/// A message naming the refused part.
pub fn decode_png_raster_within(png: &[u8], max_side: u32) -> Result<Raster, String> {
    let parts = read_png_parts(png)?;
    let (width, height, depth, color) = parts.ihdr;
    if width == 0 || height == 0 {
        return Err("no ihdr".into());
    }
    // A hostile IHDR can declare any u32 geometry; the IDAT must then inflate
    // to `h * (1 + row bytes)` bytes, which is the unbounded allocation this
    // ceiling closes: anything larger is refused before a single inflated
    // byte is produced.
    if width > max_side || height > max_side {
        return Err("png side too large".into());
    }
    let w = width as usize;
    let h = height as usize;
    let bits = bits_per_pixel(depth, color)?;
    let row = 1 + (w * bits).div_ceil(8);
    let filter_bpp = (bits / 8).max(1);
    let expected = h.checked_mul(row).ok_or("png dims overflow")?;
    let mut raw = inflate_zlib(&parts.idat, expected)?;
    if raw.len() != expected {
        return Err(format!("raw len {} != {}", raw.len(), expected));
    }
    unfilter(&mut raw, h, row, filter_bpp)?;
    let mut rgb = vec![[255u8; 3]; w * h];
    for y in 0..h {
        let line = raw.get(y * row + 1..(y + 1) * row).unwrap_or_default();
        for x in 0..w {
            let px = match (depth, color) {
                (1, _) => {
                    let byte = line.get(x / 8).copied().unwrap_or(0);
                    let v = if (byte >> (7 - x % 8)) & 1 == 0 {
                        0
                    } else {
                        255
                    };
                    [v, v, v]
                }
                (4, _) => {
                    let byte = line.get(x / 2).copied().unwrap_or(0);
                    let idx = if x % 2 == 0 { byte >> 4 } else { byte & 0x0f };
                    *parts
                        .palette
                        .get(usize::from(idx))
                        .ok_or("png palette index")?
                }
                (_, 0 | 4) => {
                    let v = line.get(x * (bits / 8)).copied().unwrap_or(0);
                    [v, v, v]
                }
                _ => {
                    let at = x * (bits / 8);
                    [
                        line.get(at).copied().unwrap_or(0),
                        line.get(at + 1).copied().unwrap_or(0),
                        line.get(at + 2).copied().unwrap_or(0),
                    ]
                }
            };
            if let Some(slot) = rgb.get_mut(y * w + x) {
                *slot = px;
            }
        }
    }
    Ok(Raster {
        width: w,
        height: h,
        rgb,
        layout: parts.layout,
    })
}

/// Undo PNG scanline filters in place. `bpp` is bytes per complete pixel,
/// at least one for sub-byte depths.
fn unfilter(raw: &mut [u8], h: usize, row: usize, bpp: usize) -> Result<(), String> {
    for y in 0..h {
        let base = y * row;
        let filter = raw.get(base).copied().ok_or("filter")?;
        if filter > 4 {
            return Err("filter".into());
        }
        for i in 1..row {
            let at = |dy: usize, back: usize| -> u8 {
                if (dy == 1 && y == 0) || i <= back {
                    return 0;
                }
                raw.get(base + i - back - dy * row).copied().unwrap_or(0)
            };
            let a = at(0, bpp);
            let b = at(1, 0);
            let c = at(1, bpp);
            let pred = match filter {
                0 => 0,
                1 => a,
                2 => b,
                3 => a.midpoint(b),
                _ => paeth(a, b, c),
            };
            if let Some(slot) = raw.get_mut(base + i) {
                *slot = slot.wrapping_add(pred);
            }
        }
    }
    Ok(())
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i32::from(a) + i32::from(b) - i32::from(c);
    let pa = (p - i32::from(a)).abs();
    let pb = (p - i32::from(b)).abs();
    let pc = (p - i32::from(c)).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn inflate_zlib(z: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    // The encoder may deflate or store the rows; any zlib stream is read.
    // `limit` is the IHDR-derived byte count the caller expects; reading one
    // past it turns a zip-bomb IDAT (tiny input, huge stream) into a bounded
    // error instead of a multi-gigabyte allocation.
    use flate2::read::ZlibDecoder;
    use std::io::Read;
    let mut d = ZlibDecoder::new(z);
    let mut out = Vec::new();
    let capped = (limit as u64).saturating_add(1);
    d.by_ref()
        .take(capped)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() > limit {
        return Err("inflate too large".into());
    }
    if d.total_in() != z.len() as u64 {
        return Err("trailing bytes after zlib stream".into());
    }
    Ok(out)
}
