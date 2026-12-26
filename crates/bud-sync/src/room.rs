//! Room on a full phone.
//!
//! The person says once how much shall stay free. The original of a file
//! leaves the phone only when the network was seen to have it: its volume is
//! final, the holders said that they keep their shares, and a random piece
//! read back just now is the phone's own. A small picture stays in its
//! place.

use bud_circle::circle::{Circle, CircleError};
use bud_circle::shelf::Kit;
use bud_core::circle_book::{Id, DAY};
use image::codecs::jpeg::JpegEncoder;
use image::{DynamicImage, ImageDecoder, ImageReader, Limits, Rgba, RgbaImage};
use std::io::{self, Cursor};

/// The originals of the last thirty days stay.
const RECENT_DAYS: u64 = 30;
/// The longest edge of a picture that stays.
const PREVIEW: u32 = 1_024;
const MAX_PIXELS: u64 = 256_000_000;
const MAX_ALLOC: u64 = 1 << 30;

/// An original on the phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Original {
    /// Its version in the circle.
    pub version: Id,
    /// Its media type.
    pub kind: String,
    /// Its length.
    pub len: u64,
    /// When it was taken or last changed, in seconds.
    pub taken: u64,
    /// Whether the person gave it a star.
    pub starred: bool,
}

/// The phone.
pub trait Phone {
    /// The free bytes.
    ///
    /// # Errors
    ///
    /// The system's.
    fn free(&mut self) -> io::Result<u64>;

    /// The bytes of an original.
    ///
    /// # Errors
    ///
    /// The system's.
    fn read(&mut self, version: &Id) -> io::Result<Vec<u8>>;

    /// A small JPEG the system makes itself, for a film or a picture this
    /// program does not decode.
    fn picture(&mut self, version: &Id) -> Option<Vec<u8>>;

    /// Puts `preview` in the place of the original. A phone that asks its
    /// person before it deletes a photo gathers these and asks once.
    ///
    /// # Errors
    ///
    /// The system's; the original is then still there.
    fn swap(&mut self, version: &Id, preview: Option<&[u8]>) -> io::Result<()>;
}

/// Why room could not be made.
///
/// Convenience: the refusal of what a room does; `crates/bud-sync/tests/room.rs`
/// keeps one.
#[derive(Debug, thiserror::Error)]
pub enum RoomError {
    /// The circle.
    #[error(transparent)]
    Circle(#[from] CircleError),
    /// The phone.
    #[error("the phone: {0}")]
    Phone(#[from] io::Error),
}

/// The originals that may leave at `now`, the first to leave first: old and
/// large ones before others.
#[must_use]
pub fn order(originals: &[Original], now: u64) -> Vec<&Original> {
    let mut out: Vec<&Original> = originals
        .iter()
        .filter(|o| !o.starred && now.saturating_sub(o.taken) > RECENT_DAYS * DAY)
        .collect();
    out.sort_by_key(|o| {
        let age = u128::from(now.saturating_sub(o.taken));
        (
            core::cmp::Reverse(age.saturating_mul(u128::from(o.len))),
            o.version,
        )
    });
    out
}

/// Frees originals until `wanted` bytes are free, and returns those that
/// left. One that the network does not give back stays.
///
/// # Errors
///
/// [`RoomError`]; what left before has left.
pub fn make(
    kit: &mut Kit<'_>,
    circle: &mut Circle,
    phone: &mut dyn Phone,
    originals: &[Original],
    wanted: u64,
) -> Result<Vec<Id>, RoomError> {
    let mut gone = Vec::new();
    for original in order(originals, kit.now) {
        if phone.free()? >= wanted {
            break;
        }
        let content = phone.read(&original.version)?;
        let shows = ["image/", "video/"]
            .iter()
            .any(|k| original.kind.starts_with(k));
        let preview = if shows {
            match preview(&content).or_else(|| phone.picture(&original.version)) {
                Some(small) if small.len() < content.len() => Some(small),
                // Nothing would be left to see in its place, or what is left
                // would take as much room.
                _ => continue,
            }
        } else {
            None
        };
        // The answer of a network that is away is no answer.
        if !matches!(circle.is_kept(kit, &original.version, &content), Ok(true)) {
            continue;
        }
        phone.swap(&original.version, preview.as_deref())?;
        gone.push(original.version);
    }
    Ok(gone)
}

/// A small JPEG of a picture, the way its camera was held.
#[must_use]
pub fn preview(content: &[u8]) -> Option<Vec<u8>> {
    let mut reader = ImageReader::new(Cursor::new(content))
        .with_guessed_format()
        .ok()?;
    let mut limits = Limits::no_limits();
    limits.max_alloc = Some(MAX_ALLOC);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().ok()?;
    let (w, h) = decoder.dimensions();
    if u64::from(w) * u64::from(h) > MAX_PIXELS || decoder.total_bytes() > MAX_ALLOC {
        return None;
    }
    let orientation = decoder.orientation().ok()?;
    let picture = DynamicImage::from_decoder(decoder).ok()?;
    let mut small = if w.max(h) > PREVIEW {
        picture.thumbnail(PREVIEW, PREVIEW)
    } else {
        picture
    };
    small.apply_orientation(orientation);
    let mut white =
        RgbaImage::from_pixel(small.width(), small.height(), Rgba([255, 255, 255, 255]));
    image::imageops::overlay(&mut white, &small.to_rgba8(), 0, 0);
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, 80)
        .encode_image(&DynamicImage::ImageRgba8(white).to_rgb8())
        .ok()?;
    Some(out)
}
