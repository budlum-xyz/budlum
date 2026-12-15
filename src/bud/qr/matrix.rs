//! Real ISO QR module matrix for B.U.D. optical frames.
//!
//! Pin: byte mode, EC=L, deterministic mask order 0..=7 - matrices come from
//! our own `qr_encode`, so an object regenerates the exact same modules on every
//! machine and every future dependency bump.
//! `block_len` 200 lab default stays on the carousel side; here we encode one
//! A3 optical frame wire into one QR symbol.
//!
//! No external QR library is linked into this module; only the measured rules are used.

use qrcode::types::EcLevel;

use super::encode::{self as qr_encode, EncodedMatrix, QrError};

/// Lab-default: EC level L (fountain handles erasure; QR ECC handles damage).
const BUD_QR_EC: EcLevel = EcLevel::L;
/// Quiet zone modules (ISO).
pub const QUIET_ZONE: u32 = 4;
/// Pixels per module in the deterministic PNG raster.
pub const MODULE_PX: u32 = 4;
/// Hard cap on optical frame bytes stuffed into one QR (version 40 ~2.9KB EC-L).
const MAX_QR_PAYLOAD: usize = 2953;

/// Errors building or reading a QR matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrMatrixError {
    /// Payload empty.
    Empty,
    /// Payload larger than ISO QR can carry at EC=L.
    TooLarge {
        /// Observed.
        len: usize,
        /// Max.
        max: usize,
    },
    /// The encoder refused the payload. Carried as the encoder's own error so the
    /// reason (which version was reached, how long the payload was) survives to
    /// the caller instead of being flattened into a string.
    Encode(QrError),
    /// A level other than the pinned one was asked for. The encoder carries one
    /// capacity table, so another level cannot be honoured: refusing is the only
    /// honest answer, and it is what keeps a report from naming a level the
    /// symbol does not carry.
    UnsupportedEc(EcLevel),
    /// Matrix geometry inconsistent.
    Geometry,
}

impl std::fmt::Display for QrMatrixError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "qr matrix empty payload"),
            Self::TooLarge { len, max } => write!(f, "qr payload {len} > max {max}"),
            Self::Encode(e) => write!(f, "qr encode: {e}"),
            Self::UnsupportedEc(got) => {
                write!(
                    f,
                    "qr encoder is pinned to {BUD_QR_EC:?}, {got:?} was asked"
                )
            }
            Self::Geometry => write!(f, "qr matrix geometry"),
        }
    }
}

impl std::error::Error for QrMatrixError {}

/// Encoded QR symbol: module grid + version pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    /// ISO version 1..=40.
    pub version: i16,
    /// Modules per side (21 + 4*(v-1)).
    pub width: u32,
    /// Row-major colors: true = dark module.
    pub dark: Vec<bool>,
    /// Error-correction level the symbol was actually built at. Carried on the
    /// matrix so a report describes the symbol rather than the level someone
    /// intended, which is what the pinned constant alone could not promise.
    pub ec: EcLevel,
    /// ISO mask pattern carried in the QR format word.
    pub mask: u8,
}

impl QrMatrix {
    /// Encode `payload` (typically one A3 optical frame) into a QR matrix.
    ///
    /// # Errors
    ///
    /// Empty / oversized / encode failure.
    pub fn encode(payload: &[u8]) -> Result<Self, QrMatrixError> {
        Self::encode_at(payload, BUD_QR_EC)
    }

    /// Encode at a caller-named EC level, refusing one this encoder cannot honour.
    ///
    /// A caller that reports the level names it here, so the reported symbol and
    /// the requested one are one object rather than two claims about a table.
    ///
    /// # Errors
    ///
    /// Empty / oversized / encode failure / [`QrMatrixError::UnsupportedEc`].
    fn encode_at(payload: &[u8], ec: EcLevel) -> Result<Self, QrMatrixError> {
        if ec != BUD_QR_EC {
            return Err(QrMatrixError::UnsupportedEc(ec));
        }
        if payload.is_empty() {
            return Err(QrMatrixError::Empty);
        }
        if payload.len() > MAX_QR_PAYLOAD {
            return Err(QrMatrixError::TooLarge {
                len: payload.len(),
                max: MAX_QR_PAYLOAD,
            });
        }
        Self::from_encoded(
            &qr_encode::encode(payload).map_err(QrMatrixError::Encode)?,
            ec,
        )
    }

    /// Encode `payload` in byte mode at exactly ISO `version`.
    ///
    /// # Errors
    ///
    /// Empty, or a payload `version` does not hold.
    pub fn encode_version(payload: &[u8], version: u8) -> Result<Self, QrMatrixError> {
        if payload.is_empty() {
            return Err(QrMatrixError::Empty);
        }
        Self::from_encoded(
            &qr_encode::encode_at_version(payload, version).map_err(QrMatrixError::Encode)?,
            BUD_QR_EC,
        )
    }

    /// Encode `text` in the alphanumeric mode, the 45 characters Base45
    /// writes: the mode a Single Frame symbol uses.
    ///
    /// # Errors
    ///
    /// Empty / oversized / a character outside the mode / encode failure.
    pub fn encode_alphanumeric(text: &str) -> Result<Self, QrMatrixError> {
        if text.is_empty() {
            return Err(QrMatrixError::Empty);
        }
        if text.len() > qr_encode::MAX_ALPHANUMERIC_CHARS {
            return Err(QrMatrixError::TooLarge {
                len: text.len(),
                max: qr_encode::MAX_ALPHANUMERIC_CHARS,
            });
        }
        Self::from_encoded(
            &qr_encode::encode_alphanumeric(text).map_err(QrMatrixError::Encode)?,
            BUD_QR_EC,
        )
    }

    /// Flatten the encoder's own grid into the row-major form a raster wants.
    ///
    /// # Errors
    ///
    /// [`QrMatrixError::Geometry`] when the symbol has no modules.
    #[must_use]
    fn rows_of(m: &EncodedMatrix) -> Vec<bool> {
        let side = m.side_len();
        let mut dark = Vec::with_capacity(side * side);
        for y in 0..side {
            for x in 0..side {
                dark.push(m.is_dark(y, x));
            }
        }
        dark
    }

    /// Build a matrix from the encoder's symbol at the level it was asked for.
    ///
    /// # Errors
    ///
    /// [`QrMatrixError::Geometry`] when the grid is empty.
    fn from_encoded(m: &EncodedMatrix, ec: EcLevel) -> Result<Self, QrMatrixError> {
        let side = m.side_len();
        if side == 0 {
            return Err(QrMatrixError::Geometry);
        }
        let width = u32::try_from(side).map_err(|_| QrMatrixError::Geometry)?;
        Ok(Self {
            version: i16::from(m.version()),
            width,
            dark: Self::rows_of(m),
            ec,
            mask: m.mask(),
        })
    }

    /// ISO mask pattern this symbol carries.
    #[must_use]
    /// Convenience: exposed for reports and tests, which need to state which
    /// mask was actually emitted now that the encoder chooses one by trial.
    #[cfg(test)]
    const fn mask_pattern(&self) -> u8 {
        self.mask
    }

    /// Module at (x,y) dark?
    #[must_use]
    pub fn is_dark(&self, x: u32, y: u32) -> bool {
        if x >= self.width || y >= self.width {
            return false;
        }
        let i = (y * self.width + x) as usize;
        self.dark.get(i).copied().unwrap_or(false)
    }

    /// Full raster side including quiet zone, in modules.
    #[must_use]
    pub const fn raster_modules(&self) -> u32 {
        self.width.saturating_add(QUIET_ZONE.saturating_mul(2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_small_frame() {
        let m = QrMatrix::encode(b"BDL3-test-optical-frame-bytes").unwrap();
        assert!(m.width >= 21);
        assert_eq!(m.dark.len(), (m.width * m.width) as usize);
        assert!(m.mask_pattern() < 8);
    }

    /// `mask_pattern` is a getter, and a getter is exactly the shape mutation
    /// testing eats: replacing the body with `0` or with `1` left every test
    /// green (run 36149222233, shard 22/24), because the only assertion was
    /// `mask_pattern() < 8`. A constant satisfies that and still lies about
    /// which mask the symbol carries - and the mask is what a decoder needs
    /// to undo the pattern.
    #[test]
    fn mask_pattern_reports_the_field_not_a_constant() {
        let m = QrMatrix::encode(b"BDL3-mask-getter").expect("encode");
        assert!(m.mask_pattern() < 8, "the ISO mask is one of eight");
        assert_eq!(
            m.mask_pattern(),
            m.mask,
            "the getter must report the field the encoder wrote"
        );

        // Every one of the eight patterns must survive the round trip, so a
        // body pinned to any single value is caught rather than only 0 and 1.
        for mask in 0..8u8 {
            let probe = QrMatrix {
                version: m.version,
                width: m.width,
                dark: m.dark.clone(),
                ec: m.ec,
                mask,
            };
            assert_eq!(probe.mask_pattern(), mask, "mask {mask} was not reported");
        }
    }

    #[test]
    fn empty_refused() {
        assert_eq!(QrMatrix::encode(b"").unwrap_err(), QrMatrixError::Empty);
    }

    #[test]
    fn matrix_is_the_pinned_encoder_output() {
        let payload = b"BDL3-deterministic-frame";
        let m = QrMatrix::encode(payload).unwrap();
        assert_eq!(m.version, 2);
        assert_eq!(m.width, 25);
        // same payload, same modules: the encoder is ours, the choice is fixed
        let again = QrMatrix::encode(payload).unwrap();
        assert_eq!(m, again);
    }

    #[test]
    fn wrapper_matrix_decodes_through_rqrr() {
        let payload = b"BDL3-wrapper-roundtrip-payload-bytes";
        let m = QrMatrix::encode(payload).unwrap();
        let raster = m.raster_modules() as usize;
        let scale = MODULE_PX as usize;
        let img = raster * scale;
        let mut prepared = rqrr::PreparedImage::prepare_from_bitmap(img, img, |x, y| {
            let (col, row) = (x / scale, y / scale);
            let inside = QUIET_ZONE as usize..QUIET_ZONE as usize + m.width as usize;
            inside.contains(&row)
                && inside.contains(&col)
                && m.is_dark(
                    (col - QUIET_ZONE as usize) as u32,
                    (row - QUIET_ZONE as usize) as u32,
                )
        });
        let grids = prepared.detect_grids();
        assert_eq!(grids.len(), 1);
        let mut out = Vec::new();
        grids[0]
            .decode_to(&mut out)
            .expect("wrapper matrix must decode");
        assert_eq!(out, payload);
    }
}
