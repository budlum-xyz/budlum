//! Picture layouts: several symbols in one picture.
//!
//! A picture carries `planes x tiles_x x tiles_y` symbols: one per colour
//! plane (red, green, blue) and tile. Slot `i` is plane, then row, then
//! column: `i = plane x tiles_x x tiles_y + tile_y x tiles_x + tile_x`.
//! A module is dark in a plane when that channel is 0 and light at 255; a
//! reader splits channels at 128. Every symbol of a layout has the same QR
//! version, so every tile has the same size, and every symbol has a quiet
//! zone of [`QUIET_ZONE`] modules around it.
//!
//! A picture written here carries its layout in a `buDl` chunk and is read
//! back by direct sampling: each module of each slot is read at its pixel
//! centre and handed to the grid decoder. The detector never sees a tiled
//! picture: it is reserved for a screenshot of one symbol per plane
//! ([`super::optical::detect_plane_frames`]).
//!
//! The layout is presentation only: it enters no object, record, text or
//! commitment.

use super::family::QrFamily;
use super::matrix::{QrMatrix, QUIET_ZONE};
use super::optical::{decode_png_raster, png_to_optical_frame, Raster};
use super::png::{plane_palette, write_png, PngShape, QrPngError, MAX_PNG_SIDE_PX};
use crate::frame::BudFrame;
use crate::meter::Meter;

/// The version byte of the layout chunk.
const LAYOUT_CHUNK_VERSION: u8 = 1;

/// How a picture is rastered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RasterKind {
    /// 8 bit RGB: what a screen shows and a camera reads.
    Screen,
    /// 1 bit grey for one plane, 4 bit palette for three: the fewest bytes.
    Dense,
}

/// Why a layout or a picture was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// Planes other than 1 or 3.
    Planes(u8),
    /// Tiles outside `1..=4`.
    Tiles(u8, u8),
    /// Module pixels other than 1, 2 or 4.
    ModulePx(u8),
    /// QR version outside `1..=40`.
    Version(u8),
    /// The picture side is above the PNG ceiling.
    TooWide {
        /// The side the layout needs.
        side: u32,
        /// The ceiling.
        max: u32,
    },
    /// More symbols than the layout has slots.
    TooManySymbols(usize),
    /// A symbol does not fit the layout's QR version.
    Symbol(String),
    /// The picture could not be written.
    Png(QrPngError),
    /// The picture is malformed or disagrees with its layout chunk.
    Picture(String),
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Planes(p) => write!(f, "{p} planes: a layout has 1 or 3"),
            Self::Tiles(x, y) => write!(f, "{x}x{y} tiles: each side has 1 to 4"),
            Self::ModulePx(m) => write!(f, "{m} pixels a module: 1, 2 or 4"),
            Self::Version(v) => write!(f, "QR version {v}: 1 to 40"),
            Self::TooWide { side, max } => {
                write!(
                    f,
                    "a picture {side} pixels wide is above the {max} pixel ceiling"
                )
            }
            Self::TooManySymbols(n) => write!(f, "{n} symbols are more than the layout holds"),
            Self::Symbol(e) => write!(f, "symbol: {e}"),
            Self::Png(e) => write!(f, "{e}"),
            Self::Picture(e) => write!(f, "picture: {e}"),
        }
    }
}

impl std::error::Error for LayoutError {}

/// How symbols sit in one picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpticalLayout {
    /// Colour planes: 1 (grey) or 3 (red, green, blue).
    pub planes: u8,
    /// Tiles across, 1 to 4.
    pub tiles_x: u8,
    /// Tiles down, 1 to 4.
    pub tiles_y: u8,
    /// Pixels a module: 1, 2 or 4.
    pub module_px: u8,
    /// The QR version of every symbol.
    pub qr_version: u8,
}

impl OpticalLayout {
    /// One grey symbol of version 40 at 4 pixels a module: the screen frame.
    #[cfg(any(test, feature = "testing"))]
    pub const SCREEN: Self = Self {
        planes: 1,
        tiles_x: 1,
        tiles_y: 1,
        module_px: 4,
        qr_version: 40,
    };

    /// Check the layout's ranges and that its picture fits the ceiling.
    ///
    /// # Errors
    ///
    /// The first [`LayoutError`] range the layout leaves.
    pub fn validate(&self) -> Result<(), LayoutError> {
        if self.planes != 1 && self.planes != 3 {
            return Err(LayoutError::Planes(self.planes));
        }
        if !(1..=4).contains(&self.tiles_x) || !(1..=4).contains(&self.tiles_y) {
            return Err(LayoutError::Tiles(self.tiles_x, self.tiles_y));
        }
        if !matches!(self.module_px, 1 | 2 | 4) {
            return Err(LayoutError::ModulePx(self.module_px));
        }
        if !(1..=40).contains(&self.qr_version) {
            return Err(LayoutError::Version(self.qr_version));
        }
        let side = self.width_px().max(self.height_px());
        if side > MAX_PNG_SIDE_PX {
            return Err(LayoutError::TooWide {
                side,
                max: MAX_PNG_SIDE_PX,
            });
        }
        Ok(())
    }

    /// Modules a symbol side has.
    #[must_use]
    const fn modules(&self) -> u32 {
        17 + 4 * self.qr_version as u32
    }

    /// Pixels a tile side has, quiet zone included.
    #[must_use]
    const fn tile_px(&self) -> u32 {
        (self.modules() + 2 * QUIET_ZONE) * self.module_px as u32
    }

    /// Picture width in pixels.
    #[must_use]
    pub const fn width_px(&self) -> u32 {
        self.tile_px() * self.tiles_x as u32
    }

    /// Picture height in pixels.
    #[must_use]
    pub const fn height_px(&self) -> u32 {
        self.tile_px() * self.tiles_y as u32
    }

    /// Symbols one picture holds.
    #[must_use]
    pub const fn symbols(&self) -> usize {
        self.planes as usize * self.tiles_x as usize * self.tiles_y as usize
    }

    /// Plane, tile column and tile row of slot `i`.
    #[must_use]
    pub const fn slot(&self, i: usize) -> Option<(usize, u32, u32)> {
        if i >= self.symbols() {
            return None;
        }
        let per_plane = self.tiles_x as usize * self.tiles_y as usize;
        let plane = i / per_plane;
        let rest = i % per_plane;
        let tx = (rest % self.tiles_x as usize) as u32;
        let ty = (rest / self.tiles_x as usize) as u32;
        Some((plane, tx, ty))
    }

    /// The pixel at the centre of module `(mx, my)` of the tile `(tx, ty)`.
    const fn module_centre(&self, tx: u32, ty: u32, mx: u32, my: u32) -> (u32, u32) {
        let mp = self.module_px as u32;
        (
            tx * self.tile_px() + (QUIET_ZONE + mx) * mp + mp / 2,
            ty * self.tile_px() + (QUIET_ZONE + my) * mp + mp / 2,
        )
    }

    /// The six bytes of the `buDl` chunk.
    ///
    /// Convenience: public for the fuzz target `fuzz/fuzz_targets/bud_qr_layout_read.rs`.
    #[must_use]
    pub const fn to_chunk(&self) -> [u8; 6] {
        [
            LAYOUT_CHUNK_VERSION,
            self.planes,
            self.tiles_x,
            self.tiles_y,
            self.module_px,
            self.qr_version,
        ]
    }

    /// The layout a `buDl` chunk names.
    ///
    /// # Errors
    ///
    /// [`LayoutError::Picture`] for another chunk version, and the layout's
    /// range errors.
    ///
    /// Convenience: public for the fuzz target `fuzz/fuzz_targets/bud_qr_layout_read.rs`.
    pub fn from_chunk(chunk: [u8; 6]) -> Result<Self, LayoutError> {
        let [version, planes, tiles_x, tiles_y, module_px, qr_version] = chunk;
        if version != LAYOUT_CHUNK_VERSION {
            return Err(LayoutError::Picture(format!(
                "layout chunk version {version}"
            )));
        }
        let layout = Self {
            planes,
            tiles_x,
            tiles_y,
            module_px,
            qr_version,
        };
        layout.validate()?;
        Ok(layout)
    }
}

/// Draw `symbols` (frame wires, slot order) into one picture of `layout`;
/// slots past the last symbol stay light.
///
/// At one pixel a module only a reader that knows the layout reads the
/// picture, slot by slot, so its symbols come straight from their family. A
/// larger one may be photographed without its chunk: there each symbol keeps
/// the first mask the detector reads.
///
/// # Errors
///
/// A layout out of range, more symbols than slots, a symbol the layout's
/// version does not hold, or a PNG that cannot be written.
pub fn render_png(
    layout: &OpticalLayout,
    raster: RasterKind,
    symbols: &[Vec<u8>],
) -> Result<Vec<u8>, LayoutError> {
    layout.validate()?;
    if symbols.len() > layout.symbols() {
        return Err(LayoutError::TooManySymbols(symbols.len()));
    }
    let w = layout.width_px() as usize;
    let h = layout.height_px() as usize;
    // Bit `p` of a pixel is set when the pixel is dark in plane `p`.
    let mut dark = vec![0u8; w * h];
    let mp = u32::from(layout.module_px);
    let mut family: Option<QrFamily> = None;
    for (i, wire) in symbols.iter().enumerate() {
        let (plane, tx, ty) = layout.slot(i).ok_or(LayoutError::TooManySymbols(i))?;
        let matrix = if layout.module_px > 1 {
            QrMatrix::encode_version(wire, layout.qr_version)
                .map_err(|e| LayoutError::Symbol(e.to_string()))?
        } else {
            let own = match family.take().filter(|f| f.payload_len == wire.len()) {
                Some(own) => own,
                None => QrFamily::new(layout.qr_version, wire.len())
                    .map_err(|e| LayoutError::Symbol(e.to_string()))?,
            };
            family
                .insert(own)
                .scene(wire)
                .map_err(|e| LayoutError::Symbol(e.to_string()))?
        };
        let bit = 1u8 << plane;
        for my in 0..matrix.width {
            for mx in 0..matrix.width {
                if !matrix.is_dark(mx, my) {
                    continue;
                }
                let x0 = tx * layout.tile_px() + (QUIET_ZONE + mx) * mp;
                let y0 = ty * layout.tile_px() + (QUIET_ZONE + my) * mp;
                for dy in 0..mp {
                    let row = (y0 + dy) as usize * w;
                    for dx in 0..mp {
                        if let Some(px) = dark.get_mut(row + (x0 + dx) as usize) {
                            *px |= bit;
                        }
                    }
                }
            }
        }
    }
    // One plane is grey: a module dark in it is dark in every channel.
    if layout.planes == 1 {
        for px in &mut dark {
            if *px & 1 != 0 {
                *px = 0b111;
            }
        }
    }
    let shape_px = |depth: u8, color: u8| PngShape {
        width: layout.width_px(),
        height: layout.height_px(),
        depth,
        color,
    };
    let rows = dark.chunks(w.max(1));
    let png = match (raster, layout.planes) {
        (RasterKind::Screen, _) => {
            let mut raw = Vec::with_capacity(h * (1 + w * 3));
            for row in rows {
                raw.push(0);
                for px in row {
                    for plane in 0..3 {
                        raw.push(if px & (1 << plane) != 0 { 0 } else { 255 });
                    }
                }
            }
            write_png(&shape_px(8, 2), None, Some(layout.to_chunk()), &raw)
        }
        (RasterKind::Dense, 1) => {
            let mut raw = Vec::with_capacity(h * (1 + w.div_ceil(8)));
            for row in rows {
                raw.push(0);
                for byte in row.chunks(8) {
                    let mut b = 0u8;
                    for (k, px) in byte.iter().enumerate() {
                        // 1 is white in a 1 bit grey PNG.
                        if px & 1 == 0 {
                            b |= 0x80 >> k;
                        }
                    }
                    raw.push(b);
                }
            }
            write_png(&shape_px(1, 0), None, Some(layout.to_chunk()), &raw)
        }
        (RasterKind::Dense, _) => {
            let mut raw = Vec::with_capacity(h * (1 + w.div_ceil(2)));
            for row in rows {
                raw.push(0);
                for pair in row.chunks(2) {
                    let hi = pair.first().copied().unwrap_or(0) & 0x07;
                    let lo = pair.get(1).copied().unwrap_or(0) & 0x07;
                    raw.push((hi << 4) | lo);
                }
            }
            write_png(
                &shape_px(4, 3),
                Some(&plane_palette()),
                Some(layout.to_chunk()),
                &raw,
            )
        }
    };
    png.map_err(LayoutError::Png)
}

/// What one picture holds: its layout, when it names one, and the bytes of
/// each slot, `None` for a slot that does not decode (a blank slot is no
/// frame).
///
/// Convenience: the answer of `read_png`, which `src/bin/support/storage_qr.rs` calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PictureRead {
    /// The layout the picture names.
    pub layout: Option<OpticalLayout>,
    /// Each slot's bytes, in slot order.
    pub slots: Vec<Option<Vec<u8>>>,
}

/// Read a picture. With a layout chunk, by direct sampling of every slot;
/// without one, as one symbol through the detector.
///
/// # Errors
///
/// [`LayoutError::Picture`] for a malformed PNG or one whose size is not
/// its layout's, and the layout's range errors.
pub fn read_png(png: &[u8]) -> Result<PictureRead, LayoutError> {
    let raster = decode_png_raster(png).map_err(LayoutError::Picture)?;
    let Some(chunk) = raster.layout else {
        return Ok(PictureRead {
            layout: None,
            slots: vec![png_to_optical_frame(png).ok()],
        });
    };
    let layout = OpticalLayout::from_chunk(chunk)?;
    if raster.width != layout.width_px() as usize || raster.height != layout.height_px() as usize {
        return Err(LayoutError::Picture(format!(
            "{}x{} pixels, the layout draws {}x{}",
            raster.width,
            raster.height,
            layout.width_px(),
            layout.height_px()
        )));
    }
    let slots = (0..layout.symbols())
        .map(|i| whole_frame(&raster, &layout, i).or_else(|| sample_slot(&raster, &layout, i)))
        .collect();
    Ok(PictureRead {
        layout: Some(layout),
        slots,
    })
}

/// Read slot `i` module by module at the pixel centres and decode it.
fn sample_slot(raster: &Raster, layout: &OpticalLayout, i: usize) -> Option<Vec<u8>> {
    let (plane, tx, ty) = layout.slot(i)?;
    let size = layout.modules() as usize;
    let grid = rqrr::SimpleGrid::from_func(size, |mx, my| {
        let (x, y) = layout.module_centre(
            tx,
            ty,
            u32::try_from(mx).unwrap_or(u32::MAX),
            u32::try_from(my).unwrap_or(u32::MAX),
        );
        raster.is_dark(x as usize, y as usize, plane)
    });
    let mut data = Vec::new();
    rqrr::Grid::new(grid).decode_to(&mut data).ok()?;
    Some(data)
}

/// The broadcast frame a grid holds, checked without decoding: a whole
/// symbol of the family every P0 frame is of. A hurt or foreign one goes to
/// the decoder.
fn whole_frame(raster: &Raster, layout: &OpticalLayout, i: usize) -> Option<Vec<u8>> {
    let family = QrFamily::broadcast().filter(|f| f.version == layout.qr_version)?;
    let (plane, tx, ty) = layout.slot(i)?;
    let side = u32::try_from(family.side()).ok()?;
    let mut dark = Vec::with_capacity(family.side() * family.side());
    for my in 0..side {
        for mx in 0..side {
            let (x, y) = layout.module_centre(tx, ty, mx, my);
            dark.push(raster.is_dark(x as usize, y as usize, plane));
        }
    }
    family.read(&QrMatrix {
        version: i16::from(family.version),
        width: side,
        dark,
        ec: family.ec,
        mask: family.mask,
    })
}

/// The frames a picture holds, slot by slot; a slot that is not a frame is
/// skipped.
///
/// # Errors
///
/// As [`read_png`].
pub fn picture_frames(png: &[u8], meter: &mut Meter) -> Result<Vec<BudFrame>, LayoutError> {
    Ok(read_png(png)?
        .slots
        .into_iter()
        .flatten()
        .filter_map(|wire| BudFrame::decode_wire(&wire, meter).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic bytes of `len`, distinct per `seed`.
    fn payload(seed: u32, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn forty_eight_symbols_in_one_picture_read_back_by_direct_sampling() {
        let layout = OpticalLayout {
            planes: 3,
            tiles_x: 4,
            tiles_y: 4,
            module_px: 1,
            qr_version: 40,
        };
        assert_eq!(layout.width_px(), 740);
        let symbols: Vec<Vec<u8>> = (0..48).map(|i| payload(i, 2937)).collect();
        let png = render_png(&layout, RasterKind::Dense, &symbols).unwrap();
        let read = read_png(&png).unwrap();
        assert_eq!(read.layout, Some(layout));
        let got: Vec<Vec<u8>> = read.slots.into_iter().map(Option::unwrap).collect();
        assert_eq!(got, symbols);
        // The dense picture is within 1.45 times the bytes it carries.
        let carried: usize = symbols.iter().map(Vec::len).sum();
        assert!(
            png.len() * 100 <= carried * 145,
            "{} bytes for {carried}",
            png.len()
        );
    }

    /// Golden bytes of the dense formats: the 1 bit grey picture of one
    /// plane and the 4 bit palette picture of three, under the compressor
    /// `Cargo.lock` pins. The pictures are committed bytes like the screen
    /// frame's (`png::tests::png_bytes_match_the_golden_digest`); a change
    /// here changes them and needs a recorded decision, not a new constant.
    #[test]
    fn dense_pictures_match_their_golden_digests() {
        use sha2::{Digest, Sha256};
        let hex = |png: &[u8]| -> String {
            Sha256::digest(png)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let grey = OpticalLayout {
            planes: 1,
            tiles_x: 2,
            tiles_y: 1,
            module_px: 2,
            qr_version: 10,
        };
        let symbols: Vec<Vec<u8>> = (0..2).map(|i| payload(100 + i, 200)).collect();
        let one_bit = render_png(&grey, RasterKind::Dense, &symbols).unwrap();
        let colour = OpticalLayout { planes: 3, ..grey };
        let symbols: Vec<Vec<u8>> = (0..6).map(|i| payload(200 + i, 200)).collect();
        let four_bit = render_png(&colour, RasterKind::Dense, &symbols).unwrap();
        // IHDR bit depth and colour type: 1 bit grey, 4 bit palette.
        assert_eq!((one_bit.get(24), one_bit.get(25)), (Some(&1), Some(&0)));
        assert_eq!((four_bit.get(24), four_bit.get(25)), (Some(&4), Some(&3)));
        assert_eq!(
            [hex(&one_bit), hex(&four_bit)],
            [GOLDEN_DENSE_1BIT_SHA256, GOLDEN_DENSE_4BIT_SHA256],
            "dense PNG bytes drifted from their golden digests"
        );
    }

    /// `flate2` 1.1.9 with `miniz_oxide` 0.8.9, `Compression::best()`.
    const GOLDEN_DENSE_1BIT_SHA256: &str =
        "f0c4efcd874a8f0c50677c99ad256823b3356342ec2cf2273c58ee8a61b4358c";
    const GOLDEN_DENSE_4BIT_SHA256: &str =
        "22e87206c166ba0244f697447acc6b811df991095c9c63316ea24a8693d2c615";

    #[test]
    fn one_dense_symbol_is_within_its_size_bound() {
        let layout = OpticalLayout {
            module_px: 1,
            ..OpticalLayout::SCREEN
        };
        let symbol = payload(7, 2937);
        let png = render_png(&layout, RasterKind::Dense, std::slice::from_ref(&symbol)).unwrap();
        assert!(png.len() * 10 <= symbol.len() * 16, "{} bytes", png.len());
        assert_eq!(read_png(&png).unwrap().slots, vec![Some(symbol)]);
    }

    #[test]
    fn the_three_planes_read_back_through_the_detector() {
        let layout = OpticalLayout {
            planes: 3,
            tiles_x: 1,
            tiles_y: 1,
            module_px: 4,
            qr_version: 10,
        };
        let symbols: Vec<Vec<u8>> = (0..3).map(|i| payload(100 + i, 200)).collect();
        let png = render_png(&layout, RasterKind::Screen, &symbols).unwrap();
        let read = super::super::optical::detect_plane_frames(&png, 3).unwrap();
        let got: Vec<Vec<u8>> = read.into_iter().map(Option::unwrap).collect();
        assert_eq!(got, symbols);
        // Direct sampling reads the same picture.
        assert_eq!(
            read_png(&png).unwrap().slots,
            symbols.into_iter().map(Some).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_layout_wider_than_the_png_ceiling_is_refused() {
        let wide = OpticalLayout {
            planes: 1,
            tiles_x: 4,
            tiles_y: 4,
            module_px: 2,
            qr_version: 40,
        };
        assert_eq!(
            wide.validate(),
            Err(LayoutError::TooWide {
                side: 1480,
                max: MAX_PNG_SIDE_PX
            })
        );
        assert!(render_png(&wide, RasterKind::Dense, &[]).is_err());
        assert!(OpticalLayout::from_chunk(wide.to_chunk()).is_err());
        for bad in [
            OpticalLayout {
                planes: 2,
                ..OpticalLayout::SCREEN
            },
            OpticalLayout {
                tiles_x: 5,
                ..OpticalLayout::SCREEN
            },
            OpticalLayout {
                module_px: 3,
                ..OpticalLayout::SCREEN
            },
            OpticalLayout {
                qr_version: 41,
                ..OpticalLayout::SCREEN
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn a_blank_slot_is_no_frame() {
        let layout = OpticalLayout {
            planes: 1,
            tiles_x: 2,
            tiles_y: 1,
            module_px: 1,
            qr_version: 10,
        };
        let symbol = payload(3, 200);
        let png = render_png(&layout, RasterKind::Dense, std::slice::from_ref(&symbol)).unwrap();
        assert_eq!(read_png(&png).unwrap().slots, vec![Some(symbol), None]);
        let mut meter = Meter::for_object(1 << 20);
        // Neither slot is a frame: the drawn one is not frame wire bytes.
        assert!(picture_frames(&png, &mut meter).unwrap().is_empty());
    }

    #[test]
    fn the_detector_never_sees_a_tiled_picture() {
        // Source level: nothing in this module calls the detector.
        let source = include_str!("layout.rs");
        assert!(!source.contains(concat!("detect", "_grids")));
        // And the detector's entry refuses a tiled picture.
        let layout = OpticalLayout {
            planes: 1,
            tiles_x: 2,
            tiles_y: 2,
            module_px: 1,
            qr_version: 5,
        };
        let png = render_png(&layout, RasterKind::Dense, &[payload(1, 50)]).unwrap();
        assert!(super::super::optical::detect_plane_frames(&png, 1).is_err());
    }

    #[test]
    fn a_picture_whose_size_disagrees_with_its_layout_is_refused() {
        let small = OpticalLayout {
            planes: 1,
            tiles_x: 1,
            tiles_y: 1,
            module_px: 1,
            qr_version: 5,
        };
        let png = render_png(&small, RasterKind::Dense, &[payload(1, 50)]).unwrap();
        // Rewrite the chunk to claim two tiles across.
        let mut chunk = small.to_chunk();
        chunk[2] = 2;
        let at = png.windows(4).position(|w| w == b"buDl").unwrap();
        let mut forged = png.clone();
        forged[at + 4..at + 10].copy_from_slice(&chunk);
        let crc = super::super::png::crc32_png(&forged[at..at + 10]);
        forged[at + 10..at + 14].copy_from_slice(&crc.to_be_bytes());
        assert!(matches!(read_png(&forged), Err(LayoutError::Picture(_))));
    }
}
