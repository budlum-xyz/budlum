//! Ephemeral ISO QR optical presentation for B.U.D. frames.
//! `src/bin/support/storage_qr.rs` draws and reads containers through its
//! submodules, and `src/bud/upload.rs` checks frames under its error. The
//! single-frame PNG round trip here is built for tests.
//!
//! Renders [`super::frame::BudFrame`] wire payloads into deterministic ISO/IEC 18004 QR
//! matrices (byte mode, error-correction level L, deterministic mask order
//! `0..=7`) and PNG rasters, and reads PNG pixels back through the optical QR
//! detector (`png_to_optical_frame`) into verified frames.
//!
//! QR matrices and PNG rasters are strictly transient presentation artifacts:
//! their bytes never enter [`super::ContentId`], [`super::object_commitment`],
//! [`super::video::video_commitment`], or [`super::registry::BudRegistry`].

use super::frame::FrameWireError;
#[cfg(any(test, feature = "testing"))]
use super::{
    bof1::Object,
    frame::{frames_for_object_bytes, BudFrame},
    limits::{OpticalProfile, Profile},
    meter::Meter,
};
pub mod container;
pub mod encode;
pub mod family;
pub mod layout;
pub mod matrix;
pub mod optical;
pub mod png;

use matrix::QrMatrixError;
#[cfg(any(test, feature = "testing"))]
use optical::png_to_optical_frame;
use optical::OpticalError;
#[cfg(any(test, feature = "testing"))]
use png::frame_to_qr_png;
use png::QrPngError;

/// One second of ephemeral QR-PNG optical presentation frames (`fps` frames max).
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpticalSecond {
    /// Zero-based playback second (`frame_ordinal / fps`).
    pub second: u64,
    /// Ordered deterministic PNG rasters emitted during `second`.
    pub png_frames: Vec<Vec<u8>>,
}

/// Errors during ephemeral QR rendering or optical PNG decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudQrError {
    /// Logical frame wire error.
    Frame(FrameWireError),
    /// QR matrix build error.
    Matrix(QrMatrixError),
    /// PNG rasterization error.
    Png(QrPngError),
    /// Optical QR decode error.
    OpticalDecode(OpticalError),
    /// Invalid P1 optical profile envelope.
    InvalidOpticalProfile,
    /// The object's header disagrees with its fields.
    Object(super::bof1::Bof1Error),
}

impl From<super::bof1::Bof1Error> for BudQrError {
    fn from(e: super::bof1::Bof1Error) -> Self {
        Self::Object(e)
    }
}

impl From<FrameWireError> for BudQrError {
    fn from(e: FrameWireError) -> Self {
        Self::Frame(e)
    }
}

impl From<QrMatrixError> for BudQrError {
    fn from(e: QrMatrixError) -> Self {
        Self::Matrix(e)
    }
}

impl From<QrPngError> for BudQrError {
    fn from(e: QrPngError) -> Self {
        Self::Png(e)
    }
}

impl From<OpticalError> for BudQrError {
    fn from(e: OpticalError) -> Self {
        Self::OpticalDecode(e)
    }
}

/// Render one [`BudFrame`] into a deterministic grayscale PNG image.
///
/// # Errors
///
/// Returns [`BudQrError`] if QR encoding or PNG rasterization fails.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn frame_to_png(frame: &BudFrame) -> Result<Vec<u8>, BudQrError> {
    let wire = frame.encode_wire();
    Ok(frame_to_qr_png(&wire)?)
}

/// Decode a PNG image optically (greyscale raster -> QR finder/grid detection ->
/// wire bytes -> bounded [`BudFrame::decode_wire`]).
///
/// # Errors
///
/// Returns [`BudQrError`] if the PNG is malformed, contains no readable QR
/// symbol, or carries an invalid [`BudFrame`].
#[cfg(any(test, feature = "testing"))]
pub fn png_to_frame(png_bytes: &[u8], meter: &mut Meter) -> Result<BudFrame, BudQrError> {
    let wire = png_to_optical_frame(png_bytes)?;
    Ok(BudFrame::decode_wire(&wire, meter)?)
}

/// Render `object` into second-by-second ephemeral QR-PNG batches under `profile`.
///
/// # Errors
///
/// Returns [`BudQrError`] if framing or QR rasterization fails.
#[cfg(any(test, feature = "testing"))]
pub fn render_optical_seconds(
    object: &Object,
    profile: &Profile,
    repair_per_segment: u32,
) -> Result<Vec<OpticalSecond>, BudQrError> {
    let frames = frames_for_object_bytes(&object.encode()?, profile, repair_per_segment)?;
    let fps = usize::from(profile.fps.max(1));
    let mut seconds = Vec::new();
    for (sec_idx, group) in frames.chunks(fps).enumerate() {
        let mut png_frames = Vec::with_capacity(group.len());
        for frame in group {
            png_frames.push(frame_to_png(frame)?);
        }
        seconds.push(OpticalSecond {
            second: sec_idx as u64,
            png_frames,
        });
    }
    Ok(seconds)
}

/// Render `object` on demand under a derived `P1` [`OpticalProfile`]
/// (`QR v25..=30`, `550..=900` byte symbols, `10..=30` fps) without mutating
/// the canonical P0 BOF-1 object.
///
/// # Errors
///
/// Returns [`BudQrError::InvalidOpticalProfile`] if `optical` is outside P1 bounds.
#[cfg(any(test, feature = "testing"))]
pub fn render_p1_optical_seconds(
    object: &Object,
    optical: &OpticalProfile,
    repair_per_segment: u32,
) -> Result<Vec<OpticalSecond>, BudQrError> {
    if !optical.is_valid() {
        return Err(BudQrError::InvalidOpticalProfile);
    }
    render_optical_seconds(object, &optical.as_ephemeral_profile(), repair_per_segment)
}
