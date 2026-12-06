//! Embedded Link: a picture carries where an object is, never the object.
//!
//! The whole text of an object cannot hide in its NFT's image: one symbol
//! holds under 3 KB, a robust invisible mark holds a few hundred bits, a
//! fragile one dies on the first re-encoding, a mark changes the picture it
//! is in (so the picture could not be the content it marks), and every
//! marked copy would be unique, which defeats deduplication and the
//! Reference Fabric. What fits is the location: an [`EmbeddedLink`] of 128
//! bits, the first 96 bits of the object's commitment, a 4-bit version and
//! a 28-bit check. The chain keeps objects in commitment order, so the
//! prefix is a range of that index and
//! [`super::registry::BudRegistry::resolve_link`] turns a link back into the
//! object; `bud_storageResolveLink` answers it.
//!
//! The mark goes only into a preview, at the moment it is shown: the stored
//! bytes are never touched, so storage costs nothing. Sealed content has no
//! preview and so no mark. A link also travels visibly, as the Base45 text
//! of a small corner symbol ([`EmbeddedLink::to_text`]).
//!
//! The mark is a classic transform-domain spread spectrum, open and
//! deterministic, in fixed-point integers: the picture's luminance is
//! resampled by area onto a 256-pixel square, and each of its 1 024 blocks
//! of 8 by 8 carries, in twelve low-middle DCT coefficients, the sum of the
//! 128 link bits each spread by its own chip sequence. Reading resamples
//! the same way and correlates; the link's check refuses a picture that
//! carries none. No learned model is involved.
//!
//! WIRING: the preview renderer calls `embed_mark`, and a scanner `read_mark`,
//! once [`MARK_OPEN`] is set. It stays unset until the read rate under
//! re-encoding, half-size downscaling and screenshots is measured at 99 % or
//! more; below that the algorithm changes and the opening waits.

use crate::core::hash::hash_fields_bytes;

/// Domain of a link's check.
pub const LINK_TAG: &[u8] = b"bud/embedded-link/v1";
/// Domain of the mark's chip sequences.
pub const MARK_TAG: &[u8] = b"bud/embedded-mark/v1";
/// The link version this tree writes.
pub const LINK_VERSION: u8 = 1;
/// A link's length in bytes.
pub const LINK_BYTES: usize = 16;
/// The commitment prefix a link carries, in bytes (96 bits).
pub const PREFIX_BYTES: usize = 12;
/// Whether previews carry the mark: closed until its read rate is measured.
pub const MARK_OPEN: bool = false;
/// The side of the square the mark lives on.
pub const CANON_SIDE: usize = 256;
/// The shortest side a picture needs to be marked.
pub const MIN_MARK_SIDE: usize = 256;
/// The shortest side a picture needs to be read: a marked picture at half
/// size still reads.
pub const MIN_READ_SIDE: usize = 128;
/// The longest side a picture may have to be marked or read.
pub const MAX_MARK_SIDE: usize = 4096;

const BLOCK: usize = 8;
const BLOCKS_PER_SIDE: usize = CANON_SIDE / BLOCK;
const BLOCKS: usize = BLOCKS_PER_SIDE * BLOCKS_PER_SIDE;
const LINK_BITS: usize = LINK_BYTES * 8;
/// Twelve low-middle frequencies `(u, v)`: the ones a re-encoding and a
/// downscaling keep, apart from the two lowest, which the picture fills.
const COEFFS: [(usize, usize); 12] = [
    (0, 2),
    (1, 1),
    (2, 0),
    (0, 3),
    (1, 2),
    (2, 1),
    (3, 0),
    (0, 4),
    (1, 3),
    (2, 2),
    (3, 1),
    (4, 0),
];
/// The orthonormal 8-point DCT basis, `c(k) cos((2n + 1) k pi / 16)`, in
/// units of 2^-14.
const DCT_Q14: [[i64; 8]; 8] = [
    [5793, 5793, 5793, 5793, 5793, 5793, 5793, 5793],
    [8035, 6811, 4551, 1598, -1598, -4551, -6811, -8035],
    [7568, 3135, -3135, -7568, -7568, -3135, 3135, 7568],
    [6811, -1598, -8035, -4551, 4551, 8035, 1598, -6811],
    [5793, -5793, -5793, 5793, 5793, -5793, -5793, 5793],
    [4551, -8035, 1598, 6811, -6811, -1598, 8035, -4551],
    [3135, -7568, 7568, -3135, -3135, 7568, -7568, 3135],
    [1598, -4551, 6811, -8035, 8035, -6811, 4551, -1598],
];
/// How far each bit moves a coefficient, in 1/256 of a grey level.
const STRENGTH_Q8: i64 = 256;

/// Why a link or a mark does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// A version this tree does not read.
    #[error("unknown link version {0}")]
    Version(u8),
    /// The check does not match the prefix.
    #[error("the link's check fails")]
    Check,
    /// Not 32 hex digits or 24 Base45 characters.
    #[error("a malformed link")]
    Malformed,
    /// The picture is outside the sizes a mark works at.
    #[error("a {0} by {1} picture is outside the sizes a mark works at")]
    Size(usize, usize),
    /// The pixels do not fill the picture.
    #[error("the pixels do not fill the picture")]
    Geometry,
    /// No link reads from the picture.
    #[error("the picture carries no link")]
    NoMark,
}

/// Where an object is: the first 96 bits of its commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EmbeddedLink {
    prefix: [u8; PREFIX_BYTES],
}

fn check28(prefix: &[u8; PREFIX_BYTES]) -> u32 {
    let [a, b, c, d, ..] = hash_fields_bytes(&[LINK_TAG, prefix]);
    u32::from_be_bytes([a, b, c, d]) & 0x0FFF_FFFF
}

impl EmbeddedLink {
    /// The link to the object with this commitment.
    #[must_use]
    pub fn for_object(commitment: &[u8; 32]) -> Self {
        let mut prefix = [0u8; PREFIX_BYTES];
        for (dst, src) in prefix.iter_mut().zip(commitment) {
            *dst = *src;
        }
        Self { prefix }
    }

    /// The commitment prefix.
    #[must_use]
    pub const fn prefix(&self) -> &[u8; PREFIX_BYTES] {
        &self.prefix
    }

    /// Whether the link names the object with this commitment.
    #[must_use]
    pub fn names(&self, commitment: &[u8; 32]) -> bool {
        commitment.starts_with(&self.prefix)
    }

    /// The 128 bits: the prefix, then the version in the top four bits and
    /// the check in the low 28 of a big-endian word.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; LINK_BYTES] {
        let mut out = [0u8; LINK_BYTES];
        let word = (u32::from(LINK_VERSION) << 28) | check28(&self.prefix);
        for (dst, src) in out
            .iter_mut()
            .zip(self.prefix.iter().chain(word.to_be_bytes().iter()))
        {
            *dst = *src;
        }
        out
    }

    /// Read a link, refusing another version and a failed check.
    ///
    /// # Errors
    ///
    /// [`LinkError::Version`] or [`LinkError::Check`].
    pub fn from_bytes(bytes: &[u8; LINK_BYTES]) -> Result<Self, LinkError> {
        let [p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, w0, w1, w2, w3] = *bytes;
        let prefix = [p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11];
        let word = u32::from_be_bytes([w0, w1, w2, w3]);
        let version = w0 >> 4;
        if version != LINK_VERSION {
            return Err(LinkError::Version(version));
        }
        if word & 0x0FFF_FFFF != check28(&prefix) {
            return Err(LinkError::Check);
        }
        Ok(Self { prefix })
    }

    /// The link as the Base45 text of a visible corner symbol.
    #[must_use]
    pub fn to_text(&self) -> String {
        super::single_frame::base45_encode(&self.to_bytes())
    }

    /// Read a link from its 32 hex digits or its Base45 text.
    ///
    /// # Errors
    ///
    /// [`LinkError::Malformed`], or as [`Self::from_bytes`].
    pub fn parse(text: &str) -> Result<Self, LinkError> {
        let raw = if text.len() == LINK_BYTES * 2 {
            hex::decode(text).map_err(|_| LinkError::Malformed)?
        } else {
            super::single_frame::base45_decode(text).map_err(|_| LinkError::Malformed)?
        };
        let bytes: [u8; LINK_BYTES] = raw.try_into().map_err(|_| LinkError::Malformed)?;
        Self::from_bytes(&bytes)
    }
}

const fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn mark_seed() -> u64 {
    let [a, b, c, d, e, f, g, h, ..] = hash_fields_bytes(&[MARK_TAG]);
    u64::from_le_bytes([a, b, c, d, e, f, g, h])
}

/// The chips of bit `bit` over the coefficients of block `block`: bit `c`
/// of the word set means `+1` at coefficient `c`.
fn chips(seed: u64, bit: usize, block: usize) -> u64 {
    let index = bit.saturating_mul(BLOCKS).saturating_add(block);
    splitmix(seed ^ u64::try_from(index).unwrap_or(u64::MAX))
}

const fn chip(word: u64, c: usize) -> i64 {
    if (word >> c) & 1 == 1 {
        1
    } else {
        -1
    }
}

/// The twelve basis patterns, row-major over a block, in units of 2^-14.
fn basis() -> Vec<[i64; BLOCK * BLOCK]> {
    COEFFS
        .iter()
        .map(|(u, v)| {
            let mut pattern = [0i64; BLOCK * BLOCK];
            let (Some(bu), Some(bv)) = (DCT_Q14.get(*u), DCT_Q14.get(*v)) else {
                return pattern;
            };
            for (i, slot) in pattern.iter_mut().enumerate() {
                let (y, x) = (i / BLOCK, i % BLOCK);
                let (cx, cy) = (
                    bu.get(x).copied().unwrap_or(0),
                    bv.get(y).copied().unwrap_or(0),
                );
                *slot = div_round(cx * cy, 1 << 14);
            }
            pattern
        })
        .collect()
}

/// `a / b` rounded half up, for `b > 0`.
const fn div_round(a: i64, b: i64) -> i64 {
    (a + b / 2).div_euclid(b)
}

/// For each of `m` destination samples, the source samples of `n` it
/// covers and how much of each: a destination sample covers `n` units, a
/// source sample `m`.
fn area_weights(n: usize, m: usize) -> Vec<Vec<(usize, i64)>> {
    (0..m)
        .map(|i| {
            let (lo, hi) = (i.saturating_mul(n), (i + 1).saturating_mul(n));
            let (first, last) = (lo / m.max(1), hi.saturating_sub(1) / m.max(1));
            (first..=last)
                .map(|k| {
                    let start = k.saturating_mul(m).max(lo);
                    let end = (k + 1).saturating_mul(m).min(hi);
                    (k, i64::try_from(end.saturating_sub(start)).unwrap_or(0))
                })
                .collect()
        })
        .collect()
}

/// Resample by area from `sw` by `sh` onto `dw` by `dh`.
fn resample(src: &[i64], (sw, sh): (usize, usize), (dw, dh): (usize, usize)) -> Vec<i64> {
    let (wx, wy) = (area_weights(sw, dw), area_weights(sh, dh));
    let mut rows = vec![0i64; dw.saturating_mul(sh)];
    for (y, out_row) in rows.chunks_exact_mut(dw.max(1)).enumerate().take(sh) {
        let row = src.get(y * sw..(y + 1) * sw).unwrap_or(&[]);
        for (slot, ws) in out_row.iter_mut().zip(&wx) {
            *slot = ws
                .iter()
                .map(|(k, w)| row.get(*k).copied().unwrap_or(0) * w)
                .sum();
        }
    }
    let norm = i64::try_from(sw.saturating_mul(sh))
        .unwrap_or(i64::MAX)
        .max(1);
    let mut out = vec![0i64; dw.saturating_mul(dh)];
    for (out_row, ws) in out.chunks_exact_mut(dw.max(1)).zip(&wy) {
        for (x, slot) in out_row.iter_mut().enumerate() {
            let acc: i64 = ws
                .iter()
                .map(|(k, w)| rows.get(k * dw + x).copied().unwrap_or(0) * w)
                .sum();
            *slot = div_round(acc, norm);
        }
    }
    out
}

fn check_picture(luma: &[u8], width: usize, height: usize, min: usize) -> Result<(), LinkError> {
    if width.min(height) < min || width.max(height) > MAX_MARK_SIDE {
        return Err(LinkError::Size(width, height));
    }
    if width.checked_mul(height) != Some(luma.len()) {
        return Err(LinkError::Geometry);
    }
    Ok(())
}

/// Mark `link` into a picture's luminance (row-major, `width` by `height`).
///
/// # Errors
///
/// [`LinkError::Size`] or [`LinkError::Geometry`].
pub fn embed_mark(
    luma: &mut [u8],
    width: usize,
    height: usize,
    link: &EmbeddedLink,
) -> Result<(), LinkError> {
    check_picture(luma, width, height, MIN_MARK_SIDE)?;
    let bytes = link.to_bytes();
    let signs: Vec<i64> = (0..LINK_BITS)
        .map(|j| {
            let byte = bytes.get(j / 8).copied().unwrap_or(0);
            if (byte >> (7 - j % 8)) & 1 == 1 {
                1
            } else {
                -1
            }
        })
        .collect();
    let seed = mark_seed();
    let patterns = basis();
    let mut delta = vec![0i64; CANON_SIDE * CANON_SIDE];
    for block in 0..BLOCKS {
        let mut weights = [0i64; COEFFS.len()];
        for (j, sign) in signs.iter().enumerate() {
            let word = chips(seed, j, block);
            for (c, w) in weights.iter_mut().enumerate() {
                *w += sign * chip(word, c);
            }
        }
        let (bx, by) = (block % BLOCKS_PER_SIDE, block / BLOCKS_PER_SIDE);
        for i in 0..BLOCK * BLOCK {
            let value: i64 = weights
                .iter()
                .zip(&patterns)
                .map(|(w, p)| w * STRENGTH_Q8 * p.get(i).copied().unwrap_or(0))
                .sum();
            let (y, x) = (by * BLOCK + i / BLOCK, bx * BLOCK + i % BLOCK);
            if let Some(slot) = delta.get_mut(y * CANON_SIDE + x) {
                *slot = div_round(value, 1 << 14);
            }
        }
    }
    let spread = resample(&delta, (CANON_SIDE, CANON_SIDE), (width, height));
    for (px, d) in luma.iter_mut().zip(spread) {
        let v = (i64::from(*px) + div_round(d, 256)).clamp(0, 255);
        *px = u8::try_from(v).unwrap_or(*px);
    }
    Ok(())
}

/// Read the link a picture's luminance carries.
///
/// # Errors
///
/// [`LinkError::Size`], [`LinkError::Geometry`], or [`LinkError::NoMark`]
/// when the bits read fail the link's version or check.
pub fn read_mark(luma: &[u8], width: usize, height: usize) -> Result<EmbeddedLink, LinkError> {
    check_picture(luma, width, height, MIN_READ_SIDE)?;
    let src: Vec<i64> = luma.iter().map(|v| i64::from(*v) * 256).collect();
    let canon = resample(&src, (width, height), (CANON_SIDE, CANON_SIDE));
    let seed = mark_seed();
    let patterns = basis();
    let mut corr = vec![0i64; LINK_BITS];
    for block in 0..BLOCKS {
        let (bx, by) = (block % BLOCKS_PER_SIDE, block / BLOCKS_PER_SIDE);
        let mut coeffs = [0i64; COEFFS.len()];
        for (f, p) in coeffs.iter_mut().zip(&patterns) {
            let mut acc = 0i64;
            for (i, weight) in p.iter().enumerate() {
                let (y, x) = (by * BLOCK + i / BLOCK, bx * BLOCK + i % BLOCK);
                acc += canon.get(y * CANON_SIDE + x).copied().unwrap_or(0) * weight;
            }
            *f = div_round(acc, 1 << 14);
        }
        for (j, total) in corr.iter_mut().enumerate() {
            let word = chips(seed, j, block);
            *total += coeffs
                .iter()
                .enumerate()
                .map(|(c, f)| f * chip(word, c))
                .sum::<i64>();
        }
    }
    let mut bytes = [0u8; LINK_BYTES];
    for (j, total) in corr.iter().enumerate() {
        if *total > 0 {
            if let Some(byte) = bytes.get_mut(j / 8) {
                *byte |= 0x80 >> (j % 8);
            }
        }
    }
    EmbeddedLink::from_bytes(&bytes).map_err(|_| LinkError::NoMark)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A picture with smooth light, edges and grain, `w` by `h`.
    fn picture(w: usize, h: usize) -> Vec<u8> {
        (0..w * h)
            .map(|i| {
                let (x, y) = (i % w, i / w);
                let light = 60 + (x * 120) / w + (y * 50) / h;
                let edge = if (x / 64 + y / 48) % 2 == 0 { 20 } else { 0 };
                let grain = usize::from(hash_fields_bytes(&[b"grain", &i.to_le_bytes()])[0] % 9);
                u8::try_from((light + edge + grain).min(255)).unwrap()
            })
            .collect()
    }

    fn halve(luma: &[u8], w: usize, h: usize) -> Vec<u8> {
        let src: Vec<i64> = luma.iter().map(|v| i64::from(*v)).collect();
        resample(&src, (w, h), (w / 2, h / 2))
            .into_iter()
            .map(|v| u8::try_from(v.clamp(0, 255)).unwrap())
            .collect()
    }

    #[test]
    fn a_link_is_128_bits_with_a_version_and_a_check() {
        let commitment = hash_fields_bytes(&[b"an object"]);
        let link = EmbeddedLink::for_object(&commitment);
        let bytes = link.to_bytes();
        assert_eq!(bytes.len() * 8, 128);
        assert_eq!(&bytes[..PREFIX_BYTES], &commitment[..PREFIX_BYTES]);
        assert_eq!(bytes[PREFIX_BYTES] >> 4, LINK_VERSION);
        assert_eq!(EmbeddedLink::from_bytes(&bytes), Ok(link));
        assert!(link.names(&commitment));
        assert_eq!(EmbeddedLink::parse(&hex::encode(bytes)), Ok(link));
        assert_eq!(link.to_text().len(), 24);
        assert_eq!(EmbeddedLink::parse(&link.to_text()), Ok(link));
        let mut flipped = bytes;
        flipped[3] ^= 1;
        assert_eq!(EmbeddedLink::from_bytes(&flipped), Err(LinkError::Check));
        let mut later = bytes;
        later[PREFIX_BYTES] ^= 0x30;
        assert!(matches!(
            EmbeddedLink::from_bytes(&later),
            Err(LinkError::Version(_))
        ));
    }

    #[test]
    fn a_marked_preview_reads_back_its_link_and_an_unmarked_one_none() {
        let (w, h) = (640, 480);
        let original = picture(w, h);
        let link = EmbeddedLink::for_object(&hash_fields_bytes(&[b"marked object"]));
        let mut marked = original.clone();
        embed_mark(&mut marked, w, h, &link).unwrap();
        // The mark is faint: a few grey levels on average.
        let moved: u64 = original
            .iter()
            .zip(&marked)
            .map(|(a, b)| u64::from(a.abs_diff(*b)))
            .sum();
        assert!(moved < u64::try_from(w * h).unwrap() * 6, "{moved}");
        assert_eq!(read_mark(&marked, w, h), Ok(link));
        // Half size, and grain added on top, still read.
        assert_eq!(read_mark(&halve(&marked, w, h), w / 2, h / 2), Ok(link));
        let grainy: Vec<u8> = marked
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let n = hash_fields_bytes(&[b"noise", &i.to_le_bytes()])[0] % 7;
                v.saturating_add(n).saturating_sub(3)
            })
            .collect();
        assert_eq!(read_mark(&grainy, w, h), Ok(link));
        // A picture that carries no mark reads as none.
        assert_eq!(read_mark(&original, w, h), Err(LinkError::NoMark));
        // The mark is the same on every machine: integers only.
        let mut again = original;
        embed_mark(&mut again, w, h, &link).unwrap();
        assert_eq!(again, marked);
    }

    #[test]
    fn a_mark_refuses_pictures_outside_its_sizes() {
        let link = EmbeddedLink::for_object(&[7u8; 32]);
        let mut small = vec![0u8; 200 * 300];
        assert_eq!(
            embed_mark(&mut small, 200, 300, &link),
            Err(LinkError::Size(200, 300))
        );
        assert_eq!(read_mark(&[0u8; 100], 10, 10), Err(LinkError::Size(10, 10)));
        assert_eq!(read_mark(&[0u8; 100], 256, 256), Err(LinkError::Geometry));
        assert!(
            !MARK_OPEN,
            "the mark opens only after its read rate is measured"
        );
    }
}
