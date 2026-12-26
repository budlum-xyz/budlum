//! Thumbnails: a small JPEG of a stored picture, made when somebody asks.
//!
//! A thumbnail is no object. It is made from the public content, kept in
//! the gateway's view cache under the content's digest and its width, and
//! made again when that forgets it; the chain and the holders never see one.
//! The answer says so (`BUD-Derived: 1`), for what it shows is the
//! gateway's word: nobody can hold it to the commitment.
//!
//! A picture is a stranger's bytes. Its size is read before anything is
//! decoded and one over [`MAX_PIXELS`] is refused; the decoders are plain
//! Rust, hold no more than [`MAX_DECODE_BYTES`] and stop at a deadline.

use crate::bud::registry::ObjectKey;
use crate::core::hash::hash_fields_bytes;
use image::codecs::jpeg::JpegEncoder;
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, Rgb, RgbImage};
use std::io::{BufRead, Cursor, Read, Seek, SeekFrom, Write};
use std::time::Instant;

/// The header of an answer that is made from the content and is not it.
pub const DERIVED_HEADER: &str = "BUD-Derived";

/// The lengths the longest edge may have.
const WIDTHS: [u32; 5] = [64, 128, 256, 512, 1_024];

/// The most pixels a picture may have to be decoded.
pub const MAX_PIXELS: u64 = 64_000_000;

/// The longest content a thumbnail is made from.
pub const MAX_SOURCE_BYTES: u64 = 64 << 20;

/// The most memory a decoder may take.
const MAX_DECODE_BYTES: u64 = 512 << 20;

/// The quality thumbnails are written with, of 100.
const QUALITY: u8 = 80;

/// The cache key's domain tag.
const DERIVED_TAG: &[u8] = b"bud/view/jpeg/v1";

/// Why there is no thumbnail.
///
/// Convenience: the refusal of `thumbnail`, which `src/bin/budlum-gateway.rs`
/// answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedError {
    /// The content is no PNG, JPEG, GIF or WebP.
    NotAPicture,
    /// The picture has more than [`MAX_PIXELS`] pixels.
    TooLarge {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// The picture does not decode, or not in time.
    Unreadable(String),
}

impl std::fmt::Display for DerivedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAPicture => write!(f, "the content is no picture"),
            Self::TooLarge { width, height } => {
                write!(f, "{width} by {height} is over {MAX_PIXELS} pixels")
            }
            Self::Unreadable(e) => write!(f, "the picture does not read: {e}"),
        }
    }
}

impl std::error::Error for DerivedError {}

/// The width a request names: `w=<width>` and nothing else, one of
/// [`WIDTHS`].
#[must_use]
pub fn width_of(query: Option<&str>) -> Option<u32> {
    let digits = query?.strip_prefix("w=")?;
    WIDTHS.into_iter().find(|w| w.to_string() == digits)
}

/// What the thumbnail of the content with `digest` at `width` is kept under
/// in the view cache.
#[must_use]
pub fn cache_key(digest: &[u8; 32], width: u32) -> ObjectKey {
    hash_fields_bytes(&[DERIVED_TAG, digest, &width.to_le_bytes()])
}

/// The JPEG of `content` whose longest edge is `width`; a smaller picture
/// keeps its size. It stands the way its camera was held, on white where it
/// is clear, and an animation gives its first picture.
///
/// # Errors
///
/// [`DerivedError`].
pub fn thumbnail(content: &[u8], width: u32, deadline: Instant) -> Result<Vec<u8>, DerivedError> {
    let bad = |e: image::ImageError| DerivedError::Unreadable(e.to_string());
    let format = image::guess_format(content).map_err(|_| DerivedError::NotAPicture)?;
    if !matches!(
        format,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::Gif | ImageFormat::WebP
    ) {
        return Err(DerivedError::NotAPicture);
    }
    let timed = Timed {
        inner: Cursor::new(content),
        deadline,
    };
    let mut reader = ImageReader::with_format(timed, format);
    let mut limits = Limits::no_limits();
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(bad)?;
    let (w, h) = decoder.dimensions();
    if u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(DerivedError::TooLarge {
            width: w,
            height: h,
        });
    }
    if decoder.total_bytes() > MAX_DECODE_BYTES {
        return Err(DerivedError::TooLarge {
            width: w,
            height: h,
        });
    }
    let orientation = decoder.orientation().map_err(bad)?;
    let picture = DynamicImage::from_decoder(decoder).map_err(bad)?;
    let mut small = if w.max(h) > width {
        picture.thumbnail(width, width)
    } else {
        picture
    };
    small.apply_orientation(orientation);
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, QUALITY)
        .encode_image(&on_white(&small))
        .map_err(bad)?;
    Ok(out)
}

/// JPEG has no clear pixels: they are laid on white.
fn on_white(picture: &DynamicImage) -> RgbImage {
    let rgba = picture.to_rgba8();
    let mut out = RgbImage::new(rgba.width(), rgba.height());
    for (to, from) in out.pixels_mut().zip(rgba.pixels()) {
        let [r, g, b, a] = from.0;
        let lay = |c: u8| {
            let mixed = u32::from(c) * u32::from(a) + 255 * (255 - u32::from(a));
            u8::try_from((mixed + 127) / 255).unwrap_or(u8::MAX)
        };
        *to = Rgb([lay(r), lay(g), lay(b)]);
    }
    out
}

/// Bytes that stop coming at the deadline, so a decoder stops too.
struct Timed<R> {
    inner: R,
    deadline: Instant,
}

impl<R> Timed<R> {
    fn check(&self) -> std::io::Result<()> {
        if Instant::now() < self.deadline {
            Ok(())
        } else {
            Err(std::io::ErrorKind::TimedOut.into())
        }
    }
}

impl<R: Read> Read for Timed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.check()?;
        // Small steps, so the deadline is looked at while a picture decodes.
        let step = buf.len().min(16 << 10);
        self.inner.read(buf.get_mut(..step).unwrap_or_default())
    }
}

impl<R: BufRead> BufRead for Timed<R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.check()?;
        let held = self.inner.fill_buf()?;
        Ok(held.get(..held.len().min(16 << 10)).unwrap_or_default())
    }

    fn consume(&mut self, n: usize) {
        self.inner.consume(n);
    }
}

impl<R: Seek> Seek for Timed<R> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.check()?;
        self.inner.seek(to)
    }
}

/// Content gathered to make a thumbnail from: at most
/// [`MAX_SOURCE_BYTES`], and none after the deadline.
pub struct Gathered {
    bytes: Vec<u8>,
    deadline: Instant,
}

impl Gathered {
    /// Nothing yet.
    #[must_use]
    pub const fn until(deadline: Instant) -> Self {
        Self {
            bytes: Vec::new(),
            deadline,
        }
    }

    /// What was gathered.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Write for Gathered {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        if self.bytes.len().saturating_add(buf.len()) as u64 > MAX_SOURCE_BYTES {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::RgbaImage;
    use std::time::Duration;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    fn as_bytes(picture: &DynamicImage, format: ImageFormat) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        picture.write_to(&mut out, format).unwrap();
        out.into_inner()
    }

    #[test]
    fn a_thumbnail_keeps_the_shape_and_never_grows_a_picture() {
        let picture = DynamicImage::ImageRgb8(RgbImage::from_pixel(600, 300, Rgb([200, 30, 30])));
        for format in [
            ImageFormat::Png,
            ImageFormat::Jpeg,
            ImageFormat::Gif,
            ImageFormat::WebP,
        ] {
            let content = as_bytes(&picture, format);
            for (width, size) in [(64, (64, 32)), (512, (512, 256)), (1_024, (600, 300))] {
                let jpeg = thumbnail(&content, width, soon()).unwrap();
                assert_eq!(image::guess_format(&jpeg).unwrap(), ImageFormat::Jpeg);
                let small = image::load_from_memory(&jpeg).unwrap();
                assert_eq!(
                    (small.width(), small.height()),
                    size,
                    "{format:?} at {width}"
                );
            }
        }
        // A clear picture is laid on white.
        let clear = DynamicImage::ImageRgba8(RgbaImage::new(80, 80));
        let jpeg = thumbnail(&as_bytes(&clear, ImageFormat::Png), 64, soon()).unwrap();
        let small = image::load_from_memory(&jpeg).unwrap().to_rgb8();
        assert!(small.pixels().all(|p| p.0.iter().all(|c| *c > 250)));
    }

    #[test]
    fn an_oversized_picture_is_refused_before_decoding() {
        // The header claims 65 536 by 65 536; there is nothing behind it.
        let small = DynamicImage::ImageRgb8(RgbImage::new(2, 2));
        let mut png = as_bytes(&small, ImageFormat::Png);
        png[16..20].copy_from_slice(&65_536u32.to_be_bytes());
        png[20..24].copy_from_slice(&65_536u32.to_be_bytes());
        let crc = crate::bud::qr::png::crc32_png(&png[12..29]);
        png[29..33].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(
            thumbnail(&png, 64, soon()),
            Err(DerivedError::TooLarge {
                width: 65_536,
                height: 65_536
            })
        );
        assert_eq!(
            thumbnail(b"no picture", 64, soon()),
            Err(DerivedError::NotAPicture)
        );
        // Cut short, or past its time, it is refused as well.
        let picture = as_bytes(
            &DynamicImage::ImageRgb8(RgbImage::new(300, 300)),
            ImageFormat::Png,
        );
        assert!(thumbnail(&picture[..picture.len() / 2], 64, soon()).is_err());
        assert!(thumbnail(&picture, 64, Instant::now()).is_err());
        let mut late = Gathered::until(Instant::now());
        assert!(late.write_all(b"x").is_err());
    }

    #[test]
    fn a_request_names_one_of_five_widths() {
        for w in WIDTHS {
            assert_eq!(width_of(Some(&format!("w={w}"))), Some(w));
        }
        for bad in ["", "w=", "w=65", "w=064", "w=64&w=128", "x=64", "w=2048"] {
            assert_eq!(width_of(Some(bad)), None, "{bad}");
        }
        assert_eq!(width_of(None), None);
        assert_ne!(cache_key(&[1; 32], 64), cache_key(&[1; 32], 128));
        assert_ne!(cache_key(&[1; 32], 64), cache_key(&[2; 32], 64));
    }
}
