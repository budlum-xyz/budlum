//! Deterministic PNG raster of a [`QrMatrix`].
//!
//! Same discipline as catalogue PNG: filter 0, table CRC, Adler-32 handled by
//! the deflate writer. Bit-equal across machines; no floating point.
//!
//! # Why IDAT is deflated
//!
//! A QR raster is long runs of two colours, so deflate is nearly free on it.
//! The stored-block writer this replaced made every frame PNG the size of its
//! raw RGB8 buffer: measured on a 224-byte optical frame that was 203 086
//! bytes against 2 104 with deflate, a 96.6x difference, and the whole BDLV
//! video inherits it frame by frame.
//!
//! # What the determinism claim covers
//!
//! The PNG bytes go into the BDLV blob that `QrVideo::blob_commitment` and
//! the video object commitment hash, so they are committed bytes. Deflate
//! output is fixed for one compressor implementation at one level: the
//! `flate2` crate with its `rust_backend` (`miniz_oxide`), at the versions
//! `Cargo.lock` pins. It is not promised across compressor versions; a
//! dependency bump may change the bytes, and then every blob committed under
//! the old bytes stops matching. The golden test below pins the exact digest
//! of one frame so such a bump fails the build instead of the commitments.

use super::matrix::{QrMatrix, QrMatrixError, MODULE_PX, QUIET_ZONE};

/// PNG encode errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrPngError {
    /// Nested matrix error.
    Matrix(QrMatrixError),
    /// Geometry overflow.
    Geometry,
    /// zlib compression failed. No fallback output exists.
    Compress,
}

impl std::fmt::Display for QrPngError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Matrix(e) => write!(f, "qr png: {e}"),
            Self::Geometry => write!(f, "qr png geometry"),
            Self::Compress => write!(f, "qr png compression failed"),
        }
    }
}

impl std::error::Error for QrPngError {}

impl From<QrMatrixError> for QrPngError {
    fn from(e: QrMatrixError) -> Self {
        Self::Matrix(e)
    }
}

/// Upper bound on the PNG side (px) the raster encoder emits and the BDLV decoder accepts.
///
/// A QR matrix is at most 177×177 modules; at [`MODULE_PX`] per module plus quiet
/// zone the largest honest side is `(177 + 8) * 4 = 740` px, and `qr_video::decode_png_grey`
/// reuses this ceiling so a hostile IHDR cannot declare an outsized geometry.
/// 1024 leaves headroom
/// while bounding a hostile frame to a few MiB of raw pixels.
pub const MAX_PNG_SIDE_PX: u32 = 1024;

/// Render matrix to a deterministic RGB8 PNG.
/// # Errors
///
/// Propagates `QrPngError` from the step that failed; its variants name the refused conditions.
pub fn matrix_to_png(matrix: &QrMatrix) -> Result<Vec<u8>, QrPngError> {
    let side_m = matrix.raster_modules();
    let side_px = side_m.saturating_mul(MODULE_PX);
    if side_px == 0 || side_px > MAX_PNG_SIDE_PX {
        return Err(QrPngError::Geometry);
    }
    let w = side_px as usize;
    let h = w;
    // RGB raw + filter byte per row
    let mut raw = Vec::with_capacity(h * (1 + w * 3));
    let w_u32 = u32::try_from(w).map_err(|_| QrPngError::Geometry)?;
    let h_u32 = u32::try_from(h).map_err(|_| QrPngError::Geometry)?;
    for py in 0..h_u32 {
        raw.push(0); // filter None
        let my = py / MODULE_PX;
        for px in 0..w_u32 {
            let mx = px / MODULE_PX;
            let dark = if my >= QUIET_ZONE
                && mx >= QUIET_ZONE
                && my < QUIET_ZONE + matrix.width
                && mx < QUIET_ZONE + matrix.width
            {
                matrix.is_dark(mx - QUIET_ZONE, my - QUIET_ZONE)
            } else {
                false
            };
            let v = if dark { 0u8 } else { 255u8 };
            raw.push(v);
            raw.push(v);
            raw.push(v);
        }
    }
    write_png_rgb8(side_px, side_px, &raw)
}

/// Encode optical frame bytes → QR → PNG in one step.
/// # Errors
///
/// Propagates `QrPngError` from the step that failed; its variants name the refused conditions.
pub fn frame_to_qr_png(frame: &[u8]) -> Result<Vec<u8>, QrPngError> {
    let m = QrMatrix::encode(frame)?;
    matrix_to_png(&m)
}

fn write_png_rgb8(width: u32, height: u32, filtered_raw: &[u8]) -> Result<Vec<u8>, QrPngError> {
    write_png(
        &PngShape {
            width,
            height,
            depth: 8,
            color: 2,
        },
        None,
        None,
        filtered_raw,
    )
}

/// The ancillary private chunk that carries a picture's layout.
pub const LAYOUT_CHUNK: [u8; 4] = *b"buDl";

/// The geometry of one PNG written here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PngShape {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bits per sample: 1, 4 or 8.
    pub depth: u8,
    /// PNG colour type: 0 grey, 2 RGB, 3 palette.
    pub color: u8,
}

/// The palette of a three-plane dense picture: entry `i` has red dark when
/// `i & 1`, green when `i & 2` and blue when `i & 4`.
#[must_use]
pub fn plane_palette() -> [u8; 24] {
    let mut plte = [0u8; 24];
    for (i, rgb) in (0u8..8).zip(plte.chunks_mut(3)) {
        for (bit, v) in rgb.iter_mut().enumerate() {
            *v = if i & (1 << bit) != 0 { 0 } else { 255 };
        }
    }
    plte
}

/// Write a PNG of `shape` from rows already prefixed with filter 0, with an
/// optional palette and layout chunk ahead of the pixels.
///
/// # Errors
///
/// [`QrPngError::Compress`] when deflate fails.
pub fn write_png(
    shape: &PngShape,
    palette: Option<&[u8]>,
    layout: Option<[u8; 6]>,
    filtered_raw: &[u8],
) -> Result<Vec<u8>, QrPngError> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&shape.width.to_be_bytes());
    ihdr.extend_from_slice(&shape.height.to_be_bytes());
    ihdr.push(shape.depth);
    ihdr.push(shape.color);
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    write_chunk(&mut out, *b"IHDR", &ihdr);
    if let Some(layout) = layout {
        write_chunk(&mut out, LAYOUT_CHUNK, &layout);
    }
    if let Some(plte) = palette {
        write_chunk(&mut out, *b"PLTE", plte);
    }
    let idat = zlib_deflate(filtered_raw)?;
    write_chunk(&mut out, *b"IDAT", &idat);
    write_chunk(&mut out, *b"IEND", &[]);
    Ok(out)
}

/// Write one PNG chunk: length, type, body and the chunk CRC.
pub fn write_chunk(out: &mut Vec<u8>, ty: [u8; 4], data: &[u8]) {
    let data_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&data_len.to_be_bytes());
    out.extend_from_slice(&ty);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(&ty);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32_png(&crc_input).to_be_bytes());
}

/// Deflate `data` at a fixed level so the PNG stays bit-equal across machines.
/// A failed write is an error. There is no second output path.
///
/// # Errors
///
/// [`QrPngError::Compress`].
pub fn zlib_deflate(data: &[u8]) -> Result<Vec<u8>, QrPngError> {
    let mut out = Vec::new();
    zlib_deflate_via(data, &mut out)?;
    Ok(out)
}

/// Same as [`zlib_deflate`] with a caller-chosen sink, so a test can force a write error.
fn zlib_deflate_via<W: std::io::Write>(data: &[u8], sink: W) -> Result<(), QrPngError> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut enc = ZlibEncoder::new(sink, Compression::best());
    enc.write_all(data).map_err(|_| QrPngError::Compress)?;
    enc.finish().map_err(|_| QrPngError::Compress)?;
    Ok(())
}

/// The PNG chunk CRC over `data`.
#[must_use]
pub fn crc32_png(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, entry) in (0u32..256).zip(table.iter_mut()) {
        let mut c = i;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *entry = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        let te = table.get(idx).copied().unwrap_or(0);
        crc = te ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_magic_and_stable() {
        let a = frame_to_qr_png(b"stable-qr-png-payload-001").unwrap();
        let b = frame_to_qr_png(b"stable-qr-png-payload-001").unwrap();
        assert_eq!(a, b);
        assert_eq!(&a[0..8], &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    }

    /// Golden bytes: the digest of one frame's PNG under the compressor
    /// `Cargo.lock` pins. Bit-equality across two runs on one machine says
    /// nothing about a compressor bump; this does. If it fails after a
    /// dependency change, the change alters committed BDLV bytes and needs a
    /// recorded decision, not a new constant.
    #[test]
    fn png_bytes_match_the_golden_digest() {
        use sha2::{Digest, Sha256};
        let png = frame_to_qr_png(b"stable-qr-png-payload-001").unwrap();
        let digest = Sha256::digest(&png);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex, GOLDEN_PNG_SHA256,
            "PNG bytes drifted from the golden digest: the compressor changed"
        );
    }

    /// `flate2` 1.1.9 with `miniz_oxide` 0.8.9, `Compression::best()`.
    const GOLDEN_PNG_SHA256: &str =
        "1b78451705e302ef654ddf0d8e2ff6c1d3d0017688a86a2558d3a2a771435cd4";

    /// A failed sink write must surface as an error, never as a stored-zlib PNG.
    #[test]
    fn deflate_write_failure_is_an_error_not_a_stored_fallback() {
        struct FailFirstWrite {
            calls: usize,
            sink: Vec<u8>,
        }
        impl std::io::Write for FailFirstWrite {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.calls += 1;
                if self.calls == 1 {
                    return Err(std::io::Error::other("injected"));
                }
                self.sink.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = FailFirstWrite {
            calls: 0,
            sink: Vec::new(),
        };
        let data = vec![0u8; 4096];
        assert_eq!(zlib_deflate_via(&data, sink), Err(QrPngError::Compress));
    }

    /// IDAT chunk length, scanned from the chunk stream (no fixed offset).
    fn idat_len(png: &[u8]) -> usize {
        let mut off = 8usize;
        while off + 8 <= png.len() {
            let len =
                u32::from_be_bytes([png[off], png[off + 1], png[off + 2], png[off + 3]]) as usize;
            if &png[off + 4..off + 8] == b"IDAT" {
                return len;
            }
            off += 12 + len;
        }
        0
    }

    /// A QR raster is long runs of two colours, so deflate must win by a wide
    /// margin. The stored-block writer made every frame PNG the size of its raw
    /// RGB8 buffer; measured on a 224-byte optical frame that was 203 086 bytes
    /// against 2 104 with deflate. This test pins the ratio, not the number.
    #[test]
    fn png_idat_is_deflated_and_deterministic() {
        let frame = b"BDL3-optical-frame-deflate-check-payload".repeat(5);
        let a = frame_to_qr_png(&frame).unwrap();
        let b = frame_to_qr_png(&frame).unwrap();
        assert_eq!(a, b, "deflate output must stay bit-equal across runs");

        let matrix = QrMatrix::encode(&frame).unwrap();
        let side = matrix.raster_modules() * MODULE_PX;
        let raw_len = side as usize * (1 + side as usize * 3);
        let idat = idat_len(&a);
        assert!(idat > 0, "IDAT chunk must exist");
        assert!(
            idat * 10 < raw_len,
            "IDAT {idat} is not at least 10x smaller than raw {raw_len}"
        );
    }

    /// Decode our own PNG bytes for real: inflate IDAT, undo filter 0, then
    /// hand the bitmap to `rqrr`. A smaller file that no reader can
    /// open is not a win, so this test reads pixels, not our own matrix.
    fn decode_our_png(png: &[u8]) -> (u32, u32, Vec<u8>) {
        use flate2::read::ZlibDecoder;
        use std::io::Read;

        assert_eq!(
            png.get(0..8),
            Some([0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a].as_slice())
        );
        let mut off = 8usize;
        let mut width = 0u32;
        let mut height = 0u32;
        let mut idat: Vec<u8> = Vec::new();
        while off + 12 <= png.len() {
            let len =
                u32::from_be_bytes([png[off], png[off + 1], png[off + 2], png[off + 3]]) as usize;
            let ty = &png[off + 4..off + 8];
            let data = &png[off + 8..off + 8 + len];
            if ty == b"IHDR" {
                width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                assert_eq!(data[8], 8, "bit depth");
                assert_eq!(data[9], 2, "colour type RGB8");
            } else if ty == b"IDAT" {
                idat.extend_from_slice(data);
            } else if ty == b"IEND" {
                break;
            }
            off += 12 + len;
        }
        let mut raw = Vec::new();
        ZlibDecoder::new(&idat[..])
            .read_to_end(&mut raw)
            .expect("IDAT must inflate");
        let w = width as usize;
        let stride = 1 + w * 3;
        assert_eq!(raw.len(), height as usize * stride);
        let mut gray = vec![0u8; w * height as usize];
        for y in 0..height as usize {
            let row = &raw[y * stride..(y + 1) * stride];
            assert_eq!(row[0], 0, "filter must stay None so pixels are exact");
            for x in 0..w {
                let v = row[1 + x * 3];
                assert_eq!(v, row[2 + x * 3], "RGB channels must agree");
                assert_eq!(v, row[3 + x * 3], "RGB channels must agree");
                gray[y * w + x] = v;
            }
        }
        (width, height, gray)
    }

    #[test]
    fn png_pixels_decode_back_to_the_frame() {
        let frame = b"BDL3-optical-frame-roundtrip-payload".repeat(4);
        let png = frame_to_qr_png(&frame).unwrap();
        let (w, h, gray) = decode_our_png(&png);
        let mut img = rqrr::PreparedImage::prepare_from_bitmap(w as usize, h as usize, |x, y| {
            gray[(y * w as usize) + x] < 128
        });
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1, "one QR grid must be detectable");
        let (_meta, decoded) = grids[0].decode().expect("grid must decode");
        assert_eq!(decoded.as_bytes(), frame);
    }
}
