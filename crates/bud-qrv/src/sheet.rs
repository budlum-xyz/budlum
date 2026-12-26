//! A coloured scene as a picture file: a PNG, for it keeps every colour.
//!
//! One picture holds 1, 3, 6, 9 or 24 symbols ([`crate::colour`]). Nothing in
//! the file says how many: the right line is the one that draws the same
//! picture again from what it read. That a line reads is not enough, for the
//! black and white one reads a single symbol of a coloured picture.

use crate::colour::{Line, LINES};
use crate::qr::{Layouts, QrError};
use crate::unpack;

/// Light modules around a scene.
const QUIET: usize = 4;
/// The widest scene read: version 40.
const WIDEST: usize = 177;

fn crc(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(u32::MAX, |c, &b| {
        (0..8).fold(c ^ u32::from(b), |c, _| {
            (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg())
        })
    })
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    let from = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    let sum = crc(&out[from..]);
    out.extend_from_slice(&sum.to_be_bytes());
}

/// Draw `payloads`, at most as many as `line` holds, as a PNG with `scale`
/// pixels a module (1 to 32).
///
/// # Errors
///
/// [`QrError::TooLong`].
pub fn write(
    line: &Line,
    payloads: &[&[u8]],
    scale: usize,
    layouts: &mut Layouts,
) -> Result<Vec<u8>, QrError> {
    let scale = scale.clamp(1, 32);
    let (side, cells) = line.draw(payloads, layouts)?;
    let wide = (side + 2 * QUIET) * scale;
    let mut plain = Vec::with_capacity((wide * 3 + 1) * wide);
    let light = {
        let mut row = vec![255u8; wide * 3 + 1];
        row[0] = 0;
        row
    };
    for _ in 0..QUIET * scale {
        plain.extend_from_slice(&light);
    }
    for y in 0..side {
        let mut row = light.clone();
        for x in 0..side {
            let cell = &cells[(y * side + x) * 4..][..3];
            for p in 0..scale {
                row[1 + ((x + QUIET) * scale + p) * 3..][..3].copy_from_slice(cell);
            }
        }
        for _ in 0..scale {
            plain.extend_from_slice(&row);
        }
    }
    for _ in 0..QUIET * scale {
        plain.extend_from_slice(&light);
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut head = Vec::with_capacity(13);
    head.extend_from_slice(&(wide as u32).to_be_bytes());
    head.extend_from_slice(&(wide as u32).to_be_bytes());
    // Eight bits, red green blue, not interlaced.
    head.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &head);
    let packed = miniz_oxide::deflate::compress_to_vec_zlib(&plain, 6);
    chunk(&mut out, b"IDAT", &packed);
    chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

/// The payloads of a picture this module, or anything that keeps its
/// colours and its whole modules, wrote. `None` for any other file.
#[must_use]
pub fn read(png: &[u8], layouts: &mut Layouts) -> Option<Vec<Vec<u8>>> {
    let (wide, high, step, rows) = unpack::picture_rows(png)?;
    if wide != high || step < 3 || wide > (WIDEST + 2 * QUIET) * 32 {
        return None;
    }
    let pixel = |x: usize, y: usize| rows.get((y * wide + x) * step..)?.get(..3);
    // The first pixel off the light border is the corner of the first
    // module, four modules in.
    let corner = (0..wide).find(|&i| pixel(i, i).is_some_and(|p| p != [255; 3]))?;
    let scale = corner / QUIET;
    if scale == 0 || corner % QUIET != 0 || wide % scale != 0 {
        return None;
    }
    let side = (wide / scale).checked_sub(2 * QUIET)?;
    let mut cells = Vec::with_capacity(side * side * 4);
    for y in 0..side {
        for x in 0..side {
            let at = |v: usize| (v + QUIET) * scale + scale / 2;
            cells.extend_from_slice(pixel(at(x), at(y))?);
            cells.push(255);
        }
    }
    LINES.iter().filter_map(|&n| Line::new(n)).find_map(|line| {
        let (payloads, _) = line.read(side, &cells, layouts).ok()?;
        let shown: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let same = line.draw(&shown, layouts).ok()? == (side, cells.clone());
        (same && !payloads.is_empty()).then_some(payloads)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_comes_back_from_its_picture() {
        let mut layouts = Layouts::default();
        for count in LINES {
            let line = Line::new(count).unwrap();
            let payloads: Vec<Vec<u8>> = (0..count)
                .map(|k| (0..200).map(|i| (i * 7 + k * 31) as u8).collect())
                .collect();
            let shown: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
            for scale in [1, 3] {
                let png = write(&line, &shown, scale, &mut layouts).unwrap();
                assert_eq!(read(&png, &mut layouts).unwrap(), payloads, "{count}");
            }
            // The last picture of a film may hold fewer.
            let png = write(&line, &shown[..1], 2, &mut layouts).unwrap();
            assert_eq!(read(&png, &mut layouts).unwrap(), payloads[..1]);
        }
        assert!(read(b"\x89PNG\r\n\x1a\nno", &mut layouts).is_none());
    }
}
