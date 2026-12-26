//! The object as text: what lies under an NFT.
//!
//! One line a scene of the stored object, 94 printable characters, 11 of
//! them for 9 bytes. No other text of 7-bit characters is shorter by more
//! than 0.14 percent. An object of one scene is one line behind its own name,
//! and not a character more: the object holds the check of its content. Of a
//! longer one the first line names the armor and the last one holds the text
//! to the object.

use crate::machine::SCENE_BYTES;
use crate::video::MAGIC;
use sha2::{Digest, Sha256};

/// The first line.
pub const HEAD: &str = "BUD-ARMOR 1 b94";
const FOOT: &str = "end commitment=";
/// What the text of an object of one scene starts with: its first bytes.
const NAME: &str = "BQV3:";
const FIRST: u8 = 0x21;
const BASE: u128 = 94;
/// Characters that carry a last block of 0 to 9 bytes.
const CHARS: [usize; 10] = [0, 2, 3, 4, 5, 7, 8, 9, 10, 11];

/// Why a text was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextError {
    /// The first or the last line is not one of an armor.
    Frame,
    /// A line, counted from 1, holds what no scene writes.
    Line(usize),
    /// The text is not the object it names.
    Commitment,
}

impl std::fmt::Display for TextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame => write!(f, "not an armored text"),
            Self::Line(n) => write!(f, "line {n} is damaged"),
            Self::Commitment => write!(f, "the text is not the one that was written"),
        }
    }
}

impl std::error::Error for TextError {}

fn commitment(object: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"BDLM_TEXT_V1");
    h.update(object);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Characters of the armor's lines for an object of `len` bytes, without
/// the first line, the last one and the line ends.
///
/// Convenience: the characters a content takes;
/// `crates/bud-qrv/tests/text.rs` counts with it.
#[must_use]
pub const fn characters(len: usize) -> usize {
    len / SCENE_BYTES * in_line(SCENE_BYTES) + in_line(len % SCENE_BYTES)
}

const fn in_line(len: usize) -> usize {
    len / 9 * 11 + CHARS[len % 9]
}

/// Characters of the whole text of an object of `len` bytes, its last line
/// end left out.
#[must_use]
pub const fn length(len: usize) -> usize {
    if len <= SCENE_BYTES && len >= MAGIC.len() {
        return NAME.len() + in_line(len - MAGIC.len());
    }
    HEAD.len() + 1 + characters(len) + len.div_ceil(SCENE_BYTES) + FOOT.len() + 64
}

/// The characters of one scene.
fn put_line(out: &mut String, scene: &[u8]) {
    let mut digits = [0u8; 11];
    for block in scene.chunks(9) {
        let mut v = block.iter().fold(0u128, |v, &b| v << 8 | u128::from(b));
        let n = CHARS[block.len()];
        for d in digits[..n].iter_mut().rev() {
            *d = (v % BASE) as u8 + FIRST;
            v /= BASE;
        }
        out.extend(digits[..n].iter().map(|&d| char::from(d)));
    }
}

/// Write an object as text.
#[must_use]
pub fn write(object: &[u8]) -> String {
    if object.len() <= SCENE_BYTES {
        if let Some(rest) = object.strip_prefix(&MAGIC) {
            let mut out = String::from(NAME);
            put_line(&mut out, rest);
            return out;
        }
    }
    write_long(object)
}

/// Write any bytes as an armored text, whatever they are.
#[must_use]
pub fn write_long(object: &[u8]) -> String {
    let mut out = String::with_capacity(characters(object.len()) + object.len() / 2_000 + 128);
    out.push_str(HEAD);
    out.push('\n');
    for scene in object.chunks(SCENE_BYTES) {
        put_line(&mut out, scene);
        out.push('\n');
    }
    out.push_str(FOOT);
    out.push_str(&commitment(object));
    out.push('\n');
    out
}

/// The scene one line carries.
fn line(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(SCENE_BYTES);
    for part in text.as_bytes().chunks(11) {
        let len = CHARS.iter().position(|&n| n == part.len())?;
        let mut v = 0u128;
        for &c in part {
            v = v * BASE + u128::from(c.checked_sub(FIRST).filter(|&d| d < 94)?);
        }
        if v >> (8 * len) != 0 {
            return None;
        }
        out.extend((0..len).rev().map(|i| (v >> (8 * i)) as u8));
    }
    Some(out)
}

/// Read an object from its text.
///
/// # Errors
///
/// [`TextError`] for a text no object gives. One character changed anywhere
/// in a long text is found here. In a short one it is found when the object
/// opens: its content is held to its check, so what comes back is what was
/// written or nothing.
pub fn read(text: &str) -> Result<Vec<u8>, TextError> {
    if let Some(rest) = text.trim().strip_prefix(NAME) {
        let most = SCENE_BYTES - MAGIC.len();
        let scene = line(rest).filter(|s| s.len() <= most);
        return Ok([&MAGIC[..], &scene.ok_or(TextError::Line(1))?].concat());
    }
    let mut lines: Vec<&str> = text.trim().lines().map(str::trim_end).collect();
    if lines.first() != Some(&HEAD) || lines.len() < 2 {
        return Err(TextError::Frame);
    }
    let named = lines
        .pop()
        .and_then(|l| l.strip_prefix(FOOT))
        .ok_or(TextError::Frame)?;
    let mut out = Vec::new();
    let last = lines.len() - 1;
    for (n, l) in lines.iter().enumerate().skip(1) {
        let scene = line(l).ok_or(TextError::Line(n + 1))?;
        if scene.is_empty() || scene.len() > SCENE_BYTES || n < last && scene.len() != SCENE_BYTES {
            return Err(TextError::Line(n + 1));
        }
        out.extend(scene);
    }
    if commitment(&out) != named {
        return Err(TextError::Commitment);
    }
    Ok(out)
}
