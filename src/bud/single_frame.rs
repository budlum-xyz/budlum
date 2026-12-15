//! Single Frame: an object small enough for one QR symbol is its own picture.
//!
//! An object of at most `SINGLE_FRAME_MAX_BYTES` bytes (after its codec)
//! is written whole into one version-40 level-L symbol: `BUD:` and the
//! object's bytes in Base45 (RFC 9285), the alphabet of the QR alphanumeric
//! mode, so the payload grows by about 3 % in the symbol rather than the
//! 33 % base64 would cost. A short text, a small record or a link closes
//! the loop in one frame: the picture is the symbol, the symbol is the
//! object, and an NFT's image may be the symbol itself or carry it visibly.
//!
//! The symbol is presentation, exactly as QR video frames are: it is drawn
//! from the object on demand and never stored, and reading it back checks
//! the object it decodes to.

use super::bof1::{Bof1Error, Object};
use super::meter::Meter;
use super::qr::encode::{ALPHANUMERIC, MAX_ALPHANUMERIC_CHARS};
use super::qr::matrix::{QrMatrix, QrMatrixError};
use super::qr::png::{matrix_to_png, QrPngError};

/// What a Single Frame symbol's text starts with.
const SINGLE_FRAME_PREFIX: &str = "BUD:";

/// The largest object one symbol carries: `BUD:` and the Base45 of 2 861
/// bytes fill the 4 296 characters of a version-40 level-L symbol.
const SINGLE_FRAME_MAX_BYTES: usize = 2861;

/// This type is exposed for callers of `base45_decode`, `object_from_single_frame_png`, `single_frame_png`, which name it in their signatures.
///
/// Why an object has no Single Frame, or a symbol is not one.
///
/// Convenience: the error of `single_frame_png`, which `src/bin/support/storage_cli.rs` calls.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SingleFrameError {
    /// The object is larger than one symbol carries.
    #[error("an object of {0} bytes does not fit one symbol")]
    TooLarge(usize),
    /// The text does not start with `SINGLE_FRAME_PREFIX`.
    #[error("not a Single Frame symbol")]
    NotSingleFrame,
    /// The Base45 text is malformed or not canonical.
    #[error("malformed Base45")]
    Base45,
    /// The bytes are not a well-formed object.
    #[error("the symbol holds no object: {0:?}")]
    Object(Bof1Error),
    /// The symbol could not be drawn.
    #[error("the symbol could not be drawn: {0}")]
    Matrix(QrMatrixError),
    /// The raster could not be written.
    #[error("the raster could not be written: {0}")]
    Png(QrPngError),
    /// The picture holds no readable symbol.
    #[error("no symbol read: {0}")]
    Read(String),
}

/// Base45 (RFC 9285): two bytes become three characters, a last odd byte
/// two.
#[must_use]
pub fn base45_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(2).saturating_mul(3));
    let mut push = |v: u32| {
        let i = usize::try_from(v % 45).unwrap_or(0);
        out.push(ALPHANUMERIC.get(i).copied().map_or('0', char::from));
    };
    for pair in data.chunks(2) {
        match pair {
            [a, b] => {
                let n = u32::from(*a) * 256 + u32::from(*b);
                push(n);
                push(n / 45);
                push(n / 2025);
            }
            [a] => {
                let n = u32::from(*a);
                push(n);
                push(n / 45);
            }
            _ => {}
        }
    }
    out
}

/// Decode Base45, refusing a character outside the alphabet, a group that
/// overflows its bytes and a dangling character, so every byte string has
/// exactly one text.
///
/// # Errors
///
/// [`SingleFrameError::Base45`].
pub fn base45_decode(text: &str) -> Result<Vec<u8>, SingleFrameError> {
    let values: Vec<u32> = text
        .bytes()
        .map(|c| {
            ALPHANUMERIC
                .iter()
                .position(|a| *a == c)
                .and_then(|v| u32::try_from(v).ok())
        })
        .collect::<Option<_>>()
        .ok_or(SingleFrameError::Base45)?;
    let mut out = Vec::with_capacity(values.len() / 3 * 2 + 1);
    for group in values.chunks(3) {
        match group {
            [c, d, e] => {
                let n = c + d * 45 + e * 2025;
                let pair = u16::try_from(n).map_err(|_| SingleFrameError::Base45)?;
                out.extend_from_slice(&pair.to_be_bytes());
            }
            [c, d] => {
                let n = c + d * 45;
                out.push(u8::try_from(n).map_err(|_| SingleFrameError::Base45)?);
            }
            _ => return Err(SingleFrameError::Base45),
        }
    }
    Ok(out)
}

/// Whether an object of `object_len` bytes has a Single Frame.
#[must_use]
pub fn fits_single_frame(object_len: u64) -> bool {
    usize::try_from(object_len).is_ok_and(|len| len <= SINGLE_FRAME_MAX_BYTES)
}

/// The text of `object`'s Single Frame symbol.
///
/// # Errors
///
/// [`SingleFrameError::TooLarge`] past [`SINGLE_FRAME_MAX_BYTES`], or
/// [`SingleFrameError::Object`].
fn single_frame_text(object: &Object) -> Result<String, SingleFrameError> {
    let bytes = object.encode().map_err(SingleFrameError::Object)?;
    if bytes.len() > SINGLE_FRAME_MAX_BYTES {
        return Err(SingleFrameError::TooLarge(bytes.len()));
    }
    let text = format!("{SINGLE_FRAME_PREFIX}{}", base45_encode(&bytes));
    debug_assert!(text.len() <= MAX_ALPHANUMERIC_CHARS);
    Ok(text)
}

/// `object`'s Single Frame symbol.
///
/// # Errors
///
/// As [`single_frame_text`], or [`SingleFrameError::Matrix`].
fn single_frame_matrix(object: &Object) -> Result<QrMatrix, SingleFrameError> {
    QrMatrix::encode_alphanumeric(&single_frame_text(object)?).map_err(SingleFrameError::Matrix)
}

/// `object`'s Single Frame symbol as a deterministic PNG.
///
/// # Errors
///
/// As `single_frame_matrix`, or [`SingleFrameError::Png`].
pub fn single_frame_png(object: &Object) -> Result<Vec<u8>, SingleFrameError> {
    matrix_to_png(&single_frame_matrix(object)?).map_err(SingleFrameError::Png)
}

/// The object a Single Frame symbol's text holds.
///
/// # Errors
///
/// [`SingleFrameError::NotSingleFrame`], [`SingleFrameError::Base45`] or
/// [`SingleFrameError::Object`].
fn object_from_single_frame(text: &str, meter: &mut Meter) -> Result<Object, SingleFrameError> {
    let body = text
        .strip_prefix(SINGLE_FRAME_PREFIX)
        .ok_or(SingleFrameError::NotSingleFrame)?;
    let bytes = base45_decode(body)?;
    if bytes.len() > SINGLE_FRAME_MAX_BYTES {
        return Err(SingleFrameError::TooLarge(bytes.len()));
    }
    let object = Object::decode(&bytes, meter).map_err(SingleFrameError::Object)?;
    if object.encode().map_err(SingleFrameError::Object)? != bytes {
        return Err(SingleFrameError::Object(Bof1Error::TextFormat(
            "a non-canonical object",
        )));
    }
    // A public object that stands alone carries the digest of its content,
    // so a changed character decodes to bytes that no longer match it. The
    // content is charged to the meter before it is decoded. A sealed object
    // or a derivative is checked by whoever holds its key or its base.
    if !object.header.is_sealed() && object.header.base.is_none() {
        meter
            .charge_bytes(object.header.content_len)
            .map_err(|e| SingleFrameError::Object(Bof1Error::Budget(e)))?;
        object.public_content().map_err(SingleFrameError::Object)?;
    }
    Ok(object)
}

/// The object a Single Frame picture holds.
///
/// # Errors
///
/// [`SingleFrameError::Read`] for a picture with no readable symbol, or as
/// `object_from_single_frame`.
pub fn object_from_single_frame_png(
    png: &[u8],
    meter: &mut Meter,
) -> Result<Object, SingleFrameError> {
    let raw = super::qr::optical::png_to_optical_frame(png)
        .map_err(|e| SingleFrameError::Read(e.to_string()))?;
    let text = String::from_utf8(raw).map_err(|_| SingleFrameError::NotSingleFrame)?;
    object_from_single_frame(&text, meter)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meter() -> Meter {
        Meter::for_object(1 << 20)
    }

    #[test]
    fn base45_matches_the_rfc_and_has_one_text_per_byte_string() {
        // RFC 9285, section 4.
        assert_eq!(base45_encode(b"AB"), "BB8");
        assert_eq!(base45_encode(b"Hello!!"), "%69 VD92EX0");
        assert_eq!(base45_encode(b"base-45"), "UJCLQE7W581");
        assert_eq!(base45_decode("QED8WEX0").unwrap(), b"ietf!");
        for data in [&b""[..], b"\x00", b"\xff\xff", b"\x00\xff\x01"] {
            assert_eq!(base45_decode(&base45_encode(data)).unwrap(), data);
        }
        // Overflowing groups, a dangling character and foreign characters.
        assert!(base45_decode("GGW").is_err());
        assert!(base45_decode("ZZ").is_err());
        assert!(base45_decode("BB8A").is_err());
        assert!(base45_decode("bb8").is_err());
    }

    #[test]
    fn a_small_object_is_one_symbol_and_reads_back() {
        let object = Object::raw_public(b"a short note that closes the loop in one frame");
        let text = single_frame_text(&object).unwrap();
        assert!(text.starts_with(SINGLE_FRAME_PREFIX));
        assert_eq!(
            object_from_single_frame(&text, &mut meter()).unwrap(),
            object
        );
        let png = single_frame_png(&object).unwrap();
        assert_eq!(
            object_from_single_frame_png(&png, &mut meter()).unwrap(),
            object
        );
        // A changed character never yields another object silently.
        let mut bad = text.into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'0' { b'1' } else { b'0' };
        assert!(object_from_single_frame(&String::from_utf8(bad).unwrap(), &mut meter()).is_err());
    }

    #[test]
    fn the_largest_single_frame_fills_a_version_40_symbol() {
        // The header's length varints grow with the content, so the largest
        // content is the frame less the header it actually gets.
        let header = Object::raw_public(b"").encode().unwrap().len();
        let first = SINGLE_FRAME_MAX_BYTES - header;
        let grown = Object::raw_public(&vec![0x5Au8; first])
            .encode()
            .unwrap()
            .len()
            - SINGLE_FRAME_MAX_BYTES;
        let content = vec![0x5Au8; first - grown];
        let object = Object::raw_public(&content);
        assert_eq!(object.encode().unwrap().len(), SINGLE_FRAME_MAX_BYTES);
        let text = single_frame_text(&object).unwrap();
        assert_eq!(text.len(), MAX_ALPHANUMERIC_CHARS);
        assert_eq!(single_frame_matrix(&object).unwrap().version, 40);
        let max = u64::try_from(SINGLE_FRAME_MAX_BYTES).unwrap();
        assert!(fits_single_frame(max));
        assert!(!fits_single_frame(max + 1));
        let over = Object::raw_public(&[content, vec![1]].concat());
        assert_eq!(
            single_frame_text(&over),
            Err(SingleFrameError::TooLarge(SINGLE_FRAME_MAX_BYTES + 1))
        );
    }
}
