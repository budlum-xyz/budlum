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

/// Read the frame bytes of one QR PNG.
///
/// # Errors
///
/// `OpticalError::Decode` when the PNG is malformed or holds no readable grid.
pub fn png_to_optical_frame(png: &[u8]) -> Result<Vec<u8>, OpticalError> {
    let (w, h, grey) = decode_png_grey(png).map_err(OpticalError::Decode)?;
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        grey.get(y * w + x).copied().unwrap_or(255)
    });
    let grids = img.detect_grids();
    let grid = grids
        .first()
        .ok_or_else(|| OpticalError::Decode("no qr grid".into()))?;
    let mut data = Vec::new();
    grid.decode_to(&mut data)
        .map_err(|e| OpticalError::Decode(format!("{e:?}")))?;
    Ok(data)
}

/// Greyscale decode for 8 bit PNGs of color type 0, 2, 4 or 6, all five
/// filter types, no interlace. Every chunk CRC is checked. Grey is channel 0
/// of each pixel (the red channel for RGB and RGBA). 16 bit, palette and
/// interlaced images are refused with an explicit error.
fn parse_png_ihdr(chunk_body: &[u8]) -> Result<(u32, u32, usize), String> {
    if chunk_body.len() != 13 {
        return Err("ihdr".into());
    }
    let depth = chunk_body.get(8).copied().unwrap_or(0);
    let color = chunk_body.get(9).copied().unwrap_or(0);
    if depth != 8 {
        return Err("png bit depth".into());
    }
    let channels = match color {
        0 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        3 => return Err("png palette".into()),
        _ => return Err("png color type".into()),
    };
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
    Ok((u32::from_be_bytes(wb), u32::from_be_bytes(hb), channels))
}

fn next_png_chunk(png: &[u8], off: usize) -> Result<(&[u8], &[u8], usize), String> {
    let len_bytes = png.get(off..off + 4).ok_or_else(|| "png len".to_string())?;
    let mut lb = [0u8; 4];
    lb.copy_from_slice(len_bytes);
    let len = u32::from_be_bytes(lb) as usize;
    let chunk_kind = png
        .get(off + 4..off + 8)
        .ok_or_else(|| "png ty".to_string())?;
    let body_start = off.checked_add(8).ok_or("png chunk")?;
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

fn decode_png_grey(png: &[u8]) -> Result<(usize, usize, Vec<u8>), String> {
    if png.get(0..8) != Some([0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a].as_slice()) {
        return Err("png magic".into());
    }
    let mut off = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut channels = 0usize;
    let mut idat = Vec::new();
    let mut saw_ihdr = false;
    let mut saw_idat = false;
    let mut idat_closed = false;
    let mut saw_plte = false;
    let mut saw_iend = false;
    while off < png.len() {
        let (chunk_kind, chunk_body, next_off) = next_png_chunk(png, off)?;
        let len = chunk_body.len();
        off = next_off;
        // CRC-valid chunks still need a valid PNG grammar.
        if !saw_ihdr && chunk_kind != b"IHDR" {
            return Err("ihdr must be first".into());
        }
        if chunk_kind == b"IHDR" {
            if saw_ihdr {
                return Err("ihdr".into());
            }
            (width, height, channels) = parse_png_ihdr(chunk_body)?;
            saw_ihdr = true;
        } else if chunk_kind == b"PLTE" {
            // Optional suggested palette for truecolour PNGs; greyscale must
            // not carry one. This decoder does not support indexed colour.
            if saw_plte
                || saw_idat
                || !matches!(channels, 3 | 4)
                || len == 0
                || len > 768
                || !len.is_multiple_of(3)
            {
                return Err("png palette placement".into());
            }
            saw_plte = true;
        } else if chunk_kind == b"IDAT" {
            if idat_closed {
                return Err("png noncontiguous idat".into());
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
    if width == 0 || height == 0 || channels == 0 {
        return Err("no ihdr".into());
    }
    // A hostile IHDR can declare any u32 geometry; the IDAT must then inflate
    // to `h * (1 + w*channels)` bytes, which is the unbounded allocation this ceiling
    // closes. Our encoder never emits a side over `MAX_PNG_SIDE_PX`, so
    // anything larger is refused before a single inflated byte is produced.
    if width > super::png::MAX_PNG_SIDE_PX || height > super::png::MAX_PNG_SIDE_PX {
        return Err("png side too large".into());
    }
    let w = width as usize;
    let h = height as usize;
    let row = 1 + w * channels;
    let expected = h.checked_mul(row).ok_or("png dims overflow")?;
    let mut raw = inflate_zlib_stored(&idat, expected)?;
    if raw.len() != expected {
        return Err(format!("raw len {} != {}", raw.len(), expected));
    }
    unfilter(&mut raw, h, row, channels)?;
    let mut grey = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            let v = raw.get(y * row + 1 + x * channels).copied().unwrap_or(0);
            if let Some(slot) = grey.get_mut(y * w + x) {
                *slot = v;
            }
        }
    }
    Ok((w, h, grey))
}

/// Undo PNG scanline filters in place. `bpp` is bytes per pixel (8 bit depth).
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

fn inflate_zlib_stored(z: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    // Our encoder writes zlib stored only - parse that; also accept flate2 for safety.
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
