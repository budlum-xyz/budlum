//! The transforms behind the open codec ids other than raw, zstd, the JPEG
//! codec and the block frame.
//!
//! Every payload starts with a tag byte equal to its codec id. A decoder
//! enforces the caller's `content_len` before it allocates, never decodes
//! more than [`MAX_BLOCK_BYTES`], and checks the exact length at the end.
//!
//! Ids 10, 11 and 12 take a base: they are decoded with [`decode_with_base`],
//! and [`decode_codec`] refuses them with [`CodecError::NeedsBase`]. For id
//! 12 the base is a shared dictionary: a trained zstd dictionary published
//! as a public object, which many small objects of one kind code against.

use std::collections::HashMap;
use std::io::{Read, Write};

use crate::{decode, CodecError, CodecId, MAX_BLOCK_BYTES, STORE_LEVEL, ZSTD, ZSTD_WINDOW_LOG};

/// Dictionary zstd with the frozen small-text class dictionary.
pub const DICT_ZSTD: CodecId = 3;
/// Line-columnar transpose and zstd.
pub const LINE_COLUMNAR: CodecId = 4;
/// Two-byte stride delta and zstd.
const PCM_DELTA: CodecId = 7;
/// Order-1 adaptive binary range coder.
const CONTEXT_MIX: CodecId = 8;
/// One byte range of the base content.
pub const DERIVATION: CodecId = 10;
/// Copy and insert operations against the base, zstd.
pub const VERSION_DELTA: CodecId = 11;
/// zstd against a shared dictionary: the base is a zstd dictionary.
pub const SHARED_DICTIONARY: CodecId = 12;
/// The largest shared dictionary codec 12 codes against.
pub const SHARED_DICTIONARY_MAX_BYTES: usize = 1 << 20;

/// The frozen small-text class dictionary of codec 3 (a zstd dictionary,
/// 16 KiB). Trained once on text, JSON, TOML and markdown; it never changes,
/// because every codec 3 payload depends on it.
const SMALL_TEXT_DICT: &[u8] = include_bytes!("../dict/small_text_v1.zdict");
/// The largest object codec 3 is offered for.
pub const SMALL_OBJECT_MAX_BYTES: usize = 16 * 1024;

const fn tag_byte(codec: CodecId) -> u8 {
    codec as u8
}

fn zstd_compress_with(bytes: &[u8], level: i32, long_range: bool) -> Result<Vec<u8>, CodecError> {
    let mut enc = zstd::stream::Encoder::new(Vec::new(), level)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    if long_range {
        enc.long_distance_matching(true)
            .map_err(|e| CodecError::Encode(e.to_string()))?;
        enc.window_log(ZSTD_WINDOW_LOG)
            .map_err(|e| CodecError::Encode(e.to_string()))?;
    }
    enc.include_checksum(false)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    enc.write_all(bytes)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    enc.finish().map_err(|e| CodecError::Encode(e.to_string()))
}

fn wrap_tagged_zstd(
    codec: CodecId,
    mode: u8,
    transformed: &[u8],
    level: i32,
    long_range: bool,
) -> Result<Vec<u8>, CodecError> {
    let raw_len = u32::try_from(transformed.len())
        .map_err(|_| CodecError::Encode(String::from("transformed stream exceeds u32")))?;
    let comp = zstd_compress_with(transformed, level, long_range)?;
    let mut out = Vec::with_capacity(6 + comp.len());
    out.push(tag_byte(codec));
    out.push(mode);
    out.extend_from_slice(&raw_len.to_le_bytes());
    out.extend_from_slice(&comp);
    Ok(out)
}

fn unwrap_tagged_zstd(
    expected_codec: CodecId,
    payload: &[u8],
    max_decoded_bytes: u64,
) -> Result<(u8, Vec<u8>), CodecError> {
    let hdr = payload
        .get(..6)
        .ok_or_else(|| CodecError::Malformed(String::from("truncated codec header")))?;
    let got_tag = *hdr
        .first()
        .ok_or_else(|| CodecError::Malformed(String::from("missing codec tag")))?;
    if got_tag != tag_byte(expected_codec) {
        return Err(CodecError::Malformed(String::from("codec tag mismatch")));
    }
    let mode = *hdr
        .get(1)
        .ok_or_else(|| CodecError::Malformed(String::from("missing codec mode")))?;
    let len_slice = hdr
        .get(2..6)
        .ok_or_else(|| CodecError::Malformed(String::from("missing codec length")))?;
    let mut len_arr = [0u8; 4];
    len_arr.copy_from_slice(len_slice);
    let raw_len = u64::from(u32::from_le_bytes(len_arr));
    let hard_cap = max_decoded_bytes
        .saturating_mul(2)
        .saturating_add(4096)
        .min(MAX_BLOCK_BYTES);
    if raw_len > hard_cap {
        return Err(CodecError::TooLong {
            max: max_decoded_bytes,
        });
    }
    let comp = payload.get(6..).unwrap_or(&[]);
    let decoded = decode(ZSTD, comp, raw_len)?;
    Ok((mode, decoded))
}

fn write_u32_le(buf: &mut Vec<u8>, val: u32) {
    buf.extend_from_slice(&val.to_le_bytes());
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32, CodecError> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| CodecError::Malformed(String::from("u32 offset overflow")))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| CodecError::Malformed(String::from("truncated u32")))?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    *pos = end;
    Ok(u32::from_le_bytes(arr))
}

/// Codec 8: an adaptive order-1 binary range coder.
mod range_coder {
    use super::*;

    const TOP: u32 = 1 << 24;

    struct BitModels {
        probs: Vec<u16>,
    }

    impl BitModels {
        fn new() -> Self {
            Self {
                probs: vec![2048u16; 256 * 256],
            }
        }

        fn prob(&self, prev: u8, ctx: usize) -> u16 {
            let idx = (usize::from(prev) << 8) | (ctx & 0xFF);
            self.probs.get(idx).copied().unwrap_or(2048)
        }

        fn update(&mut self, prev: u8, ctx: usize, bit: u32) {
            let idx = (usize::from(prev) << 8) | (ctx & 0xFF);
            if let Some(p) = self.probs.get_mut(idx) {
                let cur = u32::from(*p);
                let next = if bit == 0 {
                    cur + ((4096 - cur) >> 5)
                } else {
                    cur - (cur >> 5)
                };
                *p = u16::try_from(next.clamp(1, 4095)).unwrap_or(2048);
            }
        }
    }

    pub(super) fn encode(content: &[u8]) -> Result<Vec<u8>, CodecError> {
        let len_u32 = u32::try_from(content.len())
            .map_err(|_| CodecError::Encode(String::from("content exceeds u32")))?;
        let mut out = Vec::with_capacity(content.len().saturating_add(16));
        out.push(tag_byte(CONTEXT_MIX));
        out.extend_from_slice(&len_u32.to_le_bytes());

        let mut models = BitModels::new();
        let mut low = 0u64;
        let mut range = u64::from(u32::MAX);
        let mut prev = 0u8;

        for &byte in content {
            let mut ctx = 1usize;
            for bit_pos in (0..8).rev() {
                let bit = u32::from((byte >> bit_pos) & 1);
                let p = u64::from(models.prob(prev, ctx));
                let mid = (range >> 12) * p;
                if bit == 0 {
                    range = mid;
                } else {
                    low += mid;
                    range -= mid;
                }
                // Renormalising onto a byte boundary can leave a range too
                // small to split; a zero range never grows back, and the
                // loop below would write bytes forever. The format is
                // frozen, so such content is refused and another codec
                // carries it.
                if range == 0 {
                    return Err(CodecError::Encode(String::from(
                        "the range coder ran out of range",
                    )));
                }
                while (low ^ (low + range)) < u64::from(TOP)
                    || (range < u64::from(TOP)
                        && ((low.wrapping_neg()) & u64::from(TOP - 1)) < range)
                {
                    if (low ^ (low + range)) >= u64::from(TOP) {
                        range = low.wrapping_neg() & u64::from(TOP - 1);
                    }
                    let out_b = u8::try_from((low >> 24) & 0xFF).unwrap_or(0);
                    out.push(out_b);
                    range <<= 8;
                    low = (low << 8) & u64::from(u32::MAX);
                }
                models.update(prev, ctx, bit);
                ctx = (ctx << 1) | usize::try_from(bit).unwrap_or(0);
            }
            prev = byte;
        }
        for _ in 0..4 {
            let out_b = u8::try_from((low >> 24) & 0xFF).unwrap_or(0);
            out.push(out_b);
            low = (low << 8) & u64::from(u32::MAX);
        }
        Ok(out)
    }

    pub(super) fn decode(payload: &[u8], content_len: u64) -> Result<Vec<u8>, CodecError> {
        let hdr = payload
            .get(..5)
            .ok_or_else(|| CodecError::Malformed(String::from("truncated Codec 8 header")))?;
        if hdr.first().copied() != Some(tag_byte(CONTEXT_MIX)) {
            return Err(CodecError::Malformed(String::from("Codec 8 tag mismatch")));
        }
        let mut len_arr = [0u8; 4];
        if let Some(s) = hdr.get(1..5) {
            len_arr.copy_from_slice(s);
        }
        let encoded_len = u64::from(u32::from_le_bytes(len_arr));
        if encoded_len > content_len {
            return Err(CodecError::TooLong { max: content_len });
        }
        if encoded_len < content_len {
            return Err(CodecError::TooShort {
                want: content_len,
                got: encoded_len,
            });
        }
        let want =
            usize::try_from(content_len).map_err(|_| CodecError::TooLong { max: content_len })?;
        // The decoder reads exactly as many bytes as the encoder wrote: four bytes of
        // state up front and one per renormalisation, which is what the encoder emitted
        // before its own four-byte flush. A stream that runs dry before the declared length
        // does not back that length. Reading the rest as implied zero bytes would let the
        // header, not the stored payload, decide how much work the decoder does.
        let read = |at: usize, emitted: usize| -> Result<u8, CodecError> {
            payload.get(at).copied().ok_or(CodecError::TooShort {
                want: content_len,
                got: emitted as u64,
            })
        };
        let mut pos = 5usize;
        let mut code = 0u64;
        for _ in 0..4 {
            code = (code << 8) | u64::from(read(pos, 0)?);
            pos += 1;
        }

        let mut models = BitModels::new();
        let mut low = 0u64;
        let mut range = u64::from(u32::MAX);
        let mut prev = 0u8;
        let mut out = Vec::with_capacity(want.min(1 << 20));

        for _ in 0..want {
            let mut ctx = 1usize;
            let mut val = 0u8;
            for bit_pos in (0..8).rev() {
                let p = u64::from(models.prob(prev, ctx));
                let mid = (range >> 12) * p;
                let thresh = low + mid;
                let bit = if code < thresh {
                    range = mid;
                    0u32
                } else {
                    low = thresh;
                    range -= mid;
                    1u32
                };
                while (low ^ (low + range)) < u64::from(TOP)
                    || (range < u64::from(TOP)
                        && ((low.wrapping_neg()) & u64::from(TOP - 1)) < range)
                {
                    if (low ^ (low + range)) >= u64::from(TOP) {
                        range = low.wrapping_neg() & u64::from(TOP - 1);
                    }
                    let next_b = read(pos, out.len())?;
                    pos += 1;
                    code = ((code << 8) | u64::from(next_b)) & u64::from(u32::MAX);
                    range <<= 8;
                    low = (low << 8) & u64::from(u32::MAX);
                }
                models.update(prev, ctx, bit);
                ctx = (ctx << 1) | usize::try_from(bit).unwrap_or(0);
                if bit == 1 {
                    val |= 1u8 << bit_pos;
                }
            }
            out.push(val);
            prev = val;
        }
        // The decoder has now read every byte the encoder wrote, its final
        // flush included; anything after it is a second encoding.
        if pos != payload.len() {
            return Err(CodecError::Malformed(String::from(
                "trailing bytes after the Codec 8 stream",
            )));
        }
        Ok(out)
    }
}

fn xor_neighbor_encode(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len());
    let mut prev = 0u8;
    for &b in content {
        out.push(b ^ prev);
        prev = b;
    }
    out
}

fn xor_neighbor_decode(encoded: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded.len());
    let mut prev = 0u8;
    for &d in encoded {
        let orig = d ^ prev;
        out.push(orig);
        prev = orig;
    }
    out
}

fn stride_delta_encode(content: &[u8], stride: usize) -> Vec<u8> {
    if content.len() < stride || stride == 0 {
        return xor_neighbor_encode(content);
    }
    let mut out = Vec::with_capacity(content.len());
    for (idx, &b) in content.iter().enumerate() {
        let pred = idx
            .checked_sub(stride)
            .and_then(|p| content.get(p))
            .copied()
            .unwrap_or(0);
        out.push(b.wrapping_sub(pred));
    }
    out
}

fn stride_delta_decode(encoded: &[u8], stride: usize) -> Vec<u8> {
    if encoded.len() < stride || stride == 0 {
        return xor_neighbor_decode(encoded);
    }
    let mut out = Vec::with_capacity(encoded.len());
    for (idx, &d) in encoded.iter().enumerate() {
        let pred = idx
            .checked_sub(stride)
            .and_then(|p| out.get(p))
            .copied()
            .unwrap_or(0);
        out.push(d.wrapping_add(pred));
    }
    out
}

fn columnar_lines_encode(content: &[u8], sep: u8) -> Vec<u8> {
    let lines: Vec<&[u8]> = content.split(|&b| b == sep).collect();
    if lines.len() <= 1 {
        return content.to_vec();
    }
    let max_cols = lines.iter().map(|l| l.len()).max().unwrap_or(0);
    let mut out = Vec::with_capacity(content.len().saturating_add(lines.len() * 4 + 8));
    write_u32_le(&mut out, u32::try_from(lines.len()).unwrap_or(u32::MAX));
    for l in &lines {
        write_u32_le(&mut out, u32::try_from(l.len()).unwrap_or(u32::MAX));
    }
    for col in 0..max_cols {
        for line in &lines {
            if let Some(&b) = line.get(col) {
                out.push(b);
            }
        }
    }
    out
}

fn columnar_lines_decode(encoded: &[u8], sep: u8, content_len: u64) -> Result<Vec<u8>, CodecError> {
    // Mode 1 is only written for content with at least two lines, so its
    // stream always starts with the line count.
    if encoded.len() < 4 {
        return Err(CodecError::Malformed(String::from(
            "truncated columnar header",
        )));
    }
    let mut pos = 0usize;
    let count = usize::try_from(read_u32_le(encoded, &mut pos)?)
        .map_err(|_| CodecError::Malformed(String::from("line count overflow")))?;
    let max_lines = usize::try_from(content_len.saturating_add(1))
        .unwrap_or(usize::MAX)
        .min(1 << 22);
    if count > max_lines {
        return Err(CodecError::TooLong { max: content_len });
    }
    let mut lens = Vec::with_capacity(count.min(65_536));
    let mut total_chars = 0usize;
    for _ in 0..count {
        let l = usize::try_from(read_u32_le(encoded, &mut pos)?)
            .map_err(|_| CodecError::Malformed(String::from("line len overflow")))?;
        total_chars = total_chars
            .checked_add(l)
            .ok_or(CodecError::TooLong { max: content_len })?;
        if u64::try_from(total_chars).unwrap_or(u64::MAX) > content_len {
            return Err(CodecError::TooLong { max: content_len });
        }
        lens.push(l);
    }
    // The decoded length is the line bytes plus one separator between lines.
    let decoded_len = total_chars
        .checked_add(count.saturating_sub(1))
        .ok_or(CodecError::TooLong { max: content_len })?;
    if u64::try_from(decoded_len).unwrap_or(u64::MAX) > content_len {
        return Err(CodecError::TooLong { max: content_len });
    }
    let body = encoded.get(pos..).unwrap_or(&[]);
    if body.len() != total_chars {
        return Err(CodecError::Malformed(String::from(
            "columnar body len mismatch",
        )));
    }
    let mut lines: Vec<Vec<u8>> = lens.iter().map(|&l| Vec::with_capacity(l)).collect();
    // Transpose in O(total_chars): each column visits only the lines still
    // long enough to have a byte there. Walking every line for every column
    // is O(count * longest line), quadratic for one long line among many
    // empty ones.
    let mut active: Vec<usize> = lens
        .iter()
        .enumerate()
        .filter_map(|(idx, &l)| (l > 0).then_some(idx))
        .collect();
    let mut body_pos = 0usize;
    let mut col = 0usize;
    while !active.is_empty() {
        for &idx in &active {
            let b = *body
                .get(body_pos)
                .ok_or_else(|| CodecError::Malformed(String::from("truncated columnar byte")))?;
            if let Some(dst) = lines.get_mut(idx) {
                dst.push(b);
            }
            body_pos += 1;
        }
        col += 1;
        active.retain(|&idx| lens.get(idx).is_some_and(|&l| col < l));
    }
    let cap = usize::try_from(content_len).unwrap_or(0);
    let mut out = Vec::with_capacity(cap.min(1 << 20));
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push(sep);
        }
        out.extend_from_slice(line);
    }
    Ok(out)
}

fn dict_zstd_encode(content: &[u8]) -> Result<Vec<u8>, CodecError> {
    zstd_with_dictionary(DICT_ZSTD, content, SMALL_TEXT_DICT)
}

/// zstd of `content` against the zstd dictionary `dictionary`, the frame
/// naming the dictionary's id, behind the tag byte of `codec`.
fn zstd_with_dictionary(
    codec: CodecId,
    content: &[u8],
    dictionary: &[u8],
) -> Result<Vec<u8>, CodecError> {
    let mut enc = zstd::stream::Encoder::with_dictionary(Vec::new(), STORE_LEVEL, dictionary)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    enc.include_checksum(false)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    enc.include_dictid(true)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    enc.write_all(content)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    let frame = enc
        .finish()
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    let mut out = Vec::with_capacity(frame.len() + 1);
    out.push(tag_byte(codec));
    out.extend_from_slice(&frame);
    Ok(out)
}

fn dict_zstd_decode(payload: &[u8], content_len: u64) -> Result<Vec<u8>, CodecError> {
    if payload.first().copied() != Some(tag_byte(DICT_ZSTD)) {
        return Err(CodecError::Malformed(String::from("codec 3 tag mismatch")));
    }
    zstd_decode_with_dictionary(payload, SMALL_TEXT_DICT, content_len)
}

/// Decode the zstd frame after the tag byte of `payload` against the zstd
/// dictionary `dictionary`, to at most `content_len` bytes.
fn zstd_decode_with_dictionary(
    payload: &[u8],
    dictionary: &[u8],
    content_len: u64,
) -> Result<Vec<u8>, CodecError> {
    let dict = ruzstd::decoding::Dictionary::decode_dict(dictionary)
        .map_err(|e| CodecError::Malformed(e.to_string()))?;
    let mut frames = ruzstd::decoding::FrameDecoder::new();
    frames
        .add_dict(dict)
        .map_err(|e| CodecError::Malformed(e.to_string()))?;
    let source = payload.get(1..).unwrap_or(&[]);
    let mut dec = ruzstd::decoding::StreamingDecoder::new_with_decoder(source, frames)
        .map_err(|e| CodecError::Malformed(e.to_string()))?;
    let cap = usize::try_from(content_len).map_err(|_| CodecError::TooLong { max: content_len })?;
    let mut out = Vec::with_capacity(cap.min(1 << 20));
    (&mut dec)
        .take(content_len.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| CodecError::Malformed(e.to_string()))?;
    Ok(out)
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_varint(buf: &[u8], pos: &mut usize) -> Result<u64, CodecError> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let b = *buf
            .get(*pos)
            .ok_or_else(|| CodecError::Malformed(String::from("truncated varint")))?;
        *pos += 1;
        v |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(CodecError::Malformed(String::from("varint too long")))
}

/// The derivation payload naming `len` bytes of the base from `offset`.
///
/// This function is exposed for the tests in `lib.rs`, which build
/// derivation frames with it.
#[must_use]
pub(crate) fn derivation_payload(offset: u64, len: u64) -> Vec<u8> {
    let mut out = vec![tag_byte(DERIVATION), 1];
    put_varint(&mut out, offset);
    put_varint(&mut out, len);
    out
}

/// Bytes a copy must cover before it pays for its operation.
const MIN_COPY: usize = 16;
/// The stride at which base positions are indexed.
const INDEX_STRIDE: usize = 8;
/// Base positions kept for one key. Windows repeat in structured content, and
/// the first one seen is often not where the content continues.
const CANDIDATES_PER_KEY: usize = 16;

fn key_at(bytes: &[u8], at: usize) -> Option<u128> {
    let slice = bytes.get(at..at.checked_add(MIN_COPY)?)?;
    let mut arr = [0u8; 16];
    arr.copy_from_slice(slice);
    Some(u128::from_le_bytes(arr))
}

/// The copy that `content[p..]` makes from `base[b..]`: extended backwards
/// down to `floor` and then forwards, as `(content start, base start, len)`.
fn extend_copy(
    content: &[u8],
    base: &[u8],
    p: usize,
    b: usize,
    floor: usize,
) -> (usize, usize, usize) {
    let mut start = p;
    let mut from = b;
    while start > floor
        && from > 0
        && content
            .get(start - 1)
            .is_some_and(|c| base.get(from - 1) == Some(c))
    {
        start -= 1;
        from -= 1;
    }
    let len = content
        .get(start..)
        .unwrap_or_default()
        .iter()
        .zip(base.get(from..).unwrap_or_default())
        .take_while(|(c, b)| c == b)
        .count();
    (start, from, len)
}

/// The operation stream of `content` against `base`: `0, offset, len` copies
/// a base range, `1, len, bytes` inserts literal bytes.
///
/// A copy is drawn from the longest of the candidates: where the last copy
/// would continue after a replacement or an insertion, and every indexed base
/// position whose window equals the content's at this point.
fn delta_ops(content: &[u8], base: &[u8]) -> Vec<u8> {
    let mut index: HashMap<u128, Vec<usize>> = HashMap::new();
    let mut at = 0usize;
    while let Some(key) = key_at(base, at) {
        let seen = index.entry(key).or_default();
        if seen.len() < CANDIDATES_PER_KEY {
            seen.push(at);
        }
        at += INDEX_STRIDE;
    }
    let mut ops = Vec::new();
    let mut literal_start = 0usize;
    // Where the last copy ended, in the base.
    let mut base_end = 0usize;
    let mut p = 0usize;
    let flush = |ops: &mut Vec<u8>, lit: &[u8]| {
        if !lit.is_empty() {
            ops.push(1);
            put_varint(ops, lit.len() as u64);
            ops.extend_from_slice(lit);
        }
    };
    while p < content.len() {
        let gap = p - literal_start;
        let indexed = key_at(content, p).and_then(|k| index.get(&k));
        let best = [base_end.checked_add(gap), Some(base_end)]
            .into_iter()
            .flatten()
            .filter(|&b| b < base.len())
            .chain(indexed.into_iter().flatten().copied())
            .map(|b| extend_copy(content, base, p, b, literal_start))
            .max_by_key(|&(_, _, len)| len);
        let Some((start, from, len)) = best.filter(|&(_, _, len)| len >= MIN_COPY) else {
            p += 1;
            continue;
        };
        flush(
            &mut ops,
            content.get(literal_start..start).unwrap_or_default(),
        );
        ops.push(0);
        put_varint(&mut ops, from as u64);
        put_varint(&mut ops, len as u64);
        p = start + len;
        literal_start = p;
        base_end = from + len;
    }
    flush(&mut ops, content.get(literal_start..).unwrap_or_default());
    ops
}

fn apply_delta_ops(
    ops: &[u8],
    base: &mut dyn BaseAt,
    content_len: u64,
) -> Result<Vec<u8>, CodecError> {
    let cap = usize::try_from(content_len).map_err(|_| CodecError::TooLong { max: content_len })?;
    let mut out = Vec::with_capacity(cap.min(1 << 20));
    let mut pos = 0usize;
    while let Some(&op) = ops.get(pos) {
        pos += 1;
        match op {
            0 => {
                let offset = get_varint(ops, &mut pos)?;
                let len = get_varint(ops, &mut pos)?;
                if (out.len() as u64).saturating_add(len) > content_len {
                    return Err(CodecError::TooLong { max: content_len });
                }
                read_base_range(base, offset, len, &mut out)?;
            }
            1 => {
                let len = get_varint(ops, &mut pos)?;
                if (out.len() as u64).saturating_add(len) > content_len {
                    return Err(CodecError::TooLong { max: content_len });
                }
                let end = pos
                    .checked_add(usize::try_from(len).unwrap_or(usize::MAX))
                    .ok_or_else(|| CodecError::Malformed(String::from("insert range")))?;
                let bytes = ops
                    .get(pos..end)
                    .ok_or_else(|| CodecError::Malformed(String::from("truncated insert")))?;
                out.extend_from_slice(bytes);
                pos = end;
            }
            _ => return Err(CodecError::Malformed(String::from("unknown delta op"))),
        }
    }
    Ok(out)
}

/// A base read by position: a slice in memory, or a file a viewer spooled
/// it to, so a base of any length rebuilds a derivative with only the
/// copied ranges read.
pub trait BaseAt {
    /// Its length in bytes.
    fn base_len(&self) -> u64;

    /// Fill `buf` from `offset`; the range lies inside the base.
    ///
    /// # Errors
    ///
    /// [`CodecError::Malformed`] when the read fails.
    fn read_base_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), CodecError>;
}

impl BaseAt for &[u8] {
    fn base_len(&self) -> u64 {
        self.len() as u64
    }

    fn read_base_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), CodecError> {
        let start = usize::try_from(offset)
            .map_err(|_| CodecError::Malformed(String::from("range outside the base")))?;
        let range = start
            .checked_add(buf.len())
            .and_then(|end| self.get(start..end))
            .ok_or_else(|| CodecError::Malformed(String::from("range outside the base")))?;
        buf.copy_from_slice(range);
        Ok(())
    }
}

/// Append `base[offset..offset + len]` to `out`, refused outside the base.
fn read_base_range(
    base: &mut dyn BaseAt,
    offset: u64,
    len: u64,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if offset
        .checked_add(len)
        .is_none_or(|end| end > base.base_len())
    {
        return Err(CodecError::Malformed(String::from("copy outside the base")));
    }
    let at = out.len();
    let len =
        usize::try_from(len).map_err(|_| CodecError::Malformed(String::from("copy range")))?;
    out.resize(
        at.checked_add(len)
            .ok_or_else(|| CodecError::Malformed(String::from("copy range")))?,
        0,
    );
    let tail = out
        .get_mut(at..)
        .ok_or_else(|| CodecError::Malformed(String::from("copy range")))?;
    base.read_base_at(offset, tail)
}

/// Whether `bytes` can serve as a shared dictionary for codec 12: a zstd
/// dictionary (its magic, a nonzero id and entropy tables that parse) no
/// larger than [`SHARED_DICTIONARY_MAX_BYTES`].
#[must_use]
pub fn is_shared_dictionary(bytes: &[u8]) -> bool {
    bytes.len() <= SHARED_DICTIONARY_MAX_BYTES
        && ruzstd::decoding::Dictionary::decode_dict(bytes).is_ok_and(|d| d.id != 0)
}

/// Train a shared dictionary of at most `max_bytes` (capped at
/// [`SHARED_DICTIONARY_MAX_BYTES`]) from sample objects of one kind. The
/// trainer is encoder side: its output is published as a public object, and
/// a reader only ever needs the published bytes.
///
/// # Errors
///
/// [`CodecError::Encode`] when the samples are too few or too small to
/// train on.
pub fn train_shared_dictionary(samples: &[&[u8]], max_bytes: usize) -> Result<Vec<u8>, CodecError> {
    let dictionary = zstd::dict::from_samples(samples, max_bytes.min(SHARED_DICTIONARY_MAX_BYTES))
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    if !is_shared_dictionary(&dictionary) {
        return Err(CodecError::Encode(String::from(
            "the trainer wrote no shared dictionary",
        )));
    }
    Ok(dictionary)
}

/// Encode `content` under a base codec (10, 11 or 12) against `base`.
///
/// # Errors
///
/// [`CodecError::Encode`] when `content` is not a range of `base` (codec 10)
/// or `base` is not a shared dictionary (codec 12), or
/// [`CodecError::Unknown`] for any other id.
pub fn encode_with_base(
    codec: CodecId,
    content: &[u8],
    base: &[u8],
) -> Result<Vec<u8>, CodecError> {
    match codec {
        DERIVATION => {
            if content.is_empty() || content.len() > base.len() {
                return Err(CodecError::Encode(String::from("not a range of the base")));
            }
            let offset = base
                .windows(content.len())
                .position(|w| w == content)
                .ok_or_else(|| CodecError::Encode(String::from("not a range of the base")))?;
            Ok(derivation_payload(offset as u64, content.len() as u64))
        }
        VERSION_DELTA => {
            let ops = delta_ops(content, base);
            wrap_tagged_zstd(VERSION_DELTA, 1, &ops, STORE_LEVEL, true)
        }
        SHARED_DICTIONARY => {
            if !is_shared_dictionary(base) {
                return Err(CodecError::Encode(String::from(
                    "the base is not a shared dictionary",
                )));
            }
            zstd_with_dictionary(SHARED_DICTIONARY, content, base)
        }
        other => Err(CodecError::Unknown(other)),
    }
}

/// Decode a base codec payload (10, 11 or 12) against `base` to exactly
/// `content_len` bytes.
///
/// # Errors
///
/// [`CodecError`] for another id, a malformed payload, a range outside the
/// base or a length mismatch.
pub fn decode_with_base(
    codec: CodecId,
    payload: &[u8],
    base: &[u8],
    content_len: u64,
) -> Result<Vec<u8>, CodecError> {
    let mut at = base;
    decode_with_base_at(codec, payload, &mut at, content_len)
}

/// [`decode_with_base`] against a base read by position: only the ranges a
/// derivation or a version delta copies are read, and a shared dictionary
/// (at most [`SHARED_DICTIONARY_MAX_BYTES`]) is read whole.
///
/// # Errors
///
/// As [`decode_with_base`], and a read that fails.
pub fn decode_with_base_at(
    codec: CodecId,
    payload: &[u8],
    base: &mut dyn BaseAt,
    content_len: u64,
) -> Result<Vec<u8>, CodecError> {
    if content_len > MAX_BLOCK_BYTES {
        return Err(CodecError::TooLong {
            max: MAX_BLOCK_BYTES,
        });
    }
    let out = match codec {
        DERIVATION => {
            if payload.first().copied() != Some(tag_byte(DERIVATION))
                || payload.get(1).copied() != Some(1)
            {
                return Err(CodecError::Malformed(String::from("codec 10 header")));
            }
            let mut pos = 2usize;
            let offset = get_varint(payload, &mut pos)?;
            let len = get_varint(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(CodecError::Malformed(String::from(
                    "codec 10 trailing bytes",
                )));
            }
            if len > content_len {
                return Err(CodecError::TooLong { max: content_len });
            }
            let mut out = Vec::new();
            read_base_range(base, offset, len, &mut out)?;
            out
        }
        VERSION_DELTA => {
            let (_mode, ops) =
                unwrap_tagged_zstd(VERSION_DELTA, payload, content_len.saturating_mul(2))?;
            apply_delta_ops(&ops, base, content_len)?
        }
        SHARED_DICTIONARY => {
            if payload.first().copied() != Some(tag_byte(SHARED_DICTIONARY)) {
                return Err(CodecError::Malformed(String::from("codec 12 tag mismatch")));
            }
            if base.base_len() > SHARED_DICTIONARY_MAX_BYTES as u64 {
                return Err(CodecError::Malformed(String::from(
                    "the base is not a shared dictionary",
                )));
            }
            let mut dictionary = Vec::new();
            let whole = base.base_len();
            read_base_range(base, 0, whole, &mut dictionary)?;
            if !is_shared_dictionary(&dictionary) {
                return Err(CodecError::Malformed(String::from(
                    "the base is not a shared dictionary",
                )));
            }
            zstd_decode_with_dictionary(payload, &dictionary, content_len)?
        }
        other => return Err(CodecError::Unknown(other)),
    };
    crate::exact_len(out, content_len)
}

/// Encode `content` under one of the codecs this module implements.
///
/// # Errors
///
/// [`CodecError::Unknown`] for an id without an encoder here,
/// [`CodecError::NeedsBase`] for a base codec, or [`CodecError::Encode`].
pub fn encode_codec(codec: CodecId, content: &[u8]) -> Result<Vec<u8>, CodecError> {
    match codec {
        crate::RAW => Ok(content.to_vec()),
        crate::ZSTD => zstd_compress_with(content, STORE_LEVEL, true),
        DICT_ZSTD => dict_zstd_encode(content),
        LINE_COLUMNAR => {
            if content.contains(&b'\n') && content.len() > 32 {
                let col = columnar_lines_encode(content, b'\n');
                wrap_tagged_zstd(LINE_COLUMNAR, 1, &col, STORE_LEVEL, true)
            } else {
                wrap_tagged_zstd(LINE_COLUMNAR, 0, content, STORE_LEVEL, false)
            }
        }
        crate::JPEG => crate::jpeg::encode(content),
        PCM_DELTA => {
            let delta = stride_delta_encode(content, 2);
            wrap_tagged_zstd(PCM_DELTA, 1, &delta, STORE_LEVEL, false)
        }
        CONTEXT_MIX => range_coder::encode(content),
        DERIVATION | VERSION_DELTA | SHARED_DICTIONARY | crate::map::REFERENCE_MAP => {
            Err(CodecError::NeedsBase(codec))
        }
        other => Err(CodecError::Unknown(other)),
    }
}

/// Decode `payload` under one of the codecs this module implements, to
/// exactly `content_len` bytes.
///
/// # Errors
///
/// [`CodecError`] for an unknown id, a base codec, a malformed payload or a
/// length mismatch.
pub fn decode_codec(
    codec: CodecId,
    payload: &[u8],
    content_len: u64,
) -> Result<Vec<u8>, CodecError> {
    if content_len > MAX_BLOCK_BYTES {
        return Err(CodecError::TooLong {
            max: MAX_BLOCK_BYTES,
        });
    }
    match codec {
        DICT_ZSTD => dict_zstd_decode(payload, content_len),
        LINE_COLUMNAR => {
            let (mode, inner) = unwrap_tagged_zstd(LINE_COLUMNAR, payload, content_len)?;
            // The encoder writes 0 (stored) or 1 (columnar); any other mode
            // byte would be a second encoding of the same content.
            match mode {
                0 => Ok(inner),
                1 => columnar_lines_decode(&inner, b'\n', content_len),
                _ => Err(CodecError::Malformed(format!(
                    "unsupported line columnar mode {mode}"
                ))),
            }
        }
        crate::JPEG => crate::jpeg::decode(payload, content_len),
        PCM_DELTA => {
            let (mode, inner) = unwrap_tagged_zstd(PCM_DELTA, payload, content_len)?;
            if mode != 1 {
                return Err(CodecError::Malformed(format!(
                    "unsupported pcm delta mode {mode}"
                )));
            }
            Ok(stride_delta_decode(&inner, 2))
        }
        CONTEXT_MIX => range_coder::decode(payload, content_len),
        DERIVATION | VERSION_DELTA | SHARED_DICTIONARY | crate::map::REFERENCE_MAP => {
            Err(CodecError::NeedsBase(codec))
        }
        other => Err(CodecError::Unknown(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_codecs_refuse_a_mode_byte_their_encoder_never_writes() {
        let text = b"line one of a text\nline two of a text\nline three of a text\n";
        for codec in [LINE_COLUMNAR, PCM_DELTA] {
            let mut encoded = encode_codec(codec, text).unwrap();
            assert_eq!(
                decode_codec(codec, &encoded, text.len() as u64).unwrap(),
                text.to_vec()
            );
            encoded[1] = 0x7F;
            assert!(
                matches!(
                    decode_codec(codec, &encoded, text.len() as u64),
                    Err(CodecError::Malformed(_))
                ),
                "codec {codec} must refuse an unknown mode byte"
            );
        }
    }

    #[test]
    fn a_sparse_columnar_stream_decodes_in_linear_time_and_bounds_its_length() {
        // One long line among many empty ones: the old transpose walked every
        // line for every column.
        let lines = 20_000usize;
        let long = 20_000usize;
        let mut content = vec![b'x'; long];
        content.extend(std::iter::repeat_n(b'\n', lines));
        let col = columnar_lines_encode(&content, b'\n');
        let started = std::time::Instant::now();
        let out = columnar_lines_decode(&col, b'\n', content.len() as u64).unwrap();
        assert_eq!(out, content);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "decode took {:?}",
            started.elapsed()
        );
        // The separators count against the declared length too.
        assert!(matches!(
            columnar_lines_decode(&col, b'\n', long as u64),
            Err(CodecError::TooLong { .. })
        ));
        assert!(matches!(
            columnar_lines_decode(&[1, 0], b'\n', 2),
            Err(CodecError::Malformed(_))
        ));
    }

    #[test]
    fn a_context_mix_stream_refuses_trailing_bytes() {
        let text = b"alpha beta gamma\ndelta epsilon zeta\nalpha beta gamma\n";
        let mut encoded = encode_codec(CONTEXT_MIX, text).unwrap();
        assert_eq!(
            decode_codec(CONTEXT_MIX, &encoded, text.len() as u64).unwrap(),
            text.to_vec()
        );
        encoded.push(0xAA);
        assert!(matches!(
            decode_codec(CONTEXT_MIX, &encoded, text.len() as u64),
            Err(CodecError::Malformed(_))
        ));
    }

    #[test]
    fn the_class_dictionary_is_frozen() {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(SMALL_TEXT_DICT);
        assert_eq!(
            hex_lower(&digest),
            "d8650105e179de5296e311f3b48cf1afc87298c9342e025cd2d0d0197f80c52c"
        );
        assert_eq!(SMALL_TEXT_DICT.len(), 16 * 1024);
        assert_eq!(&SMALL_TEXT_DICT[..4], &[0x37, 0xA4, 0x30, 0xEC]);
    }

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn the_dictionary_helps_a_small_text_object() {
        let text = br#"{"name":"budlum","kind":"object","fields":[{"key":"value"}],"description":"a small JSON record of the kind the class dictionary was trained on"}"#;
        let with_dict = encode_codec(DICT_ZSTD, text).unwrap();
        let plain = zstd_compress_with(text, STORE_LEVEL, false).unwrap();
        assert!(
            with_dict.len() < plain.len(),
            "{} vs {}",
            with_dict.len(),
            plain.len()
        );
        assert_eq!(
            decode_codec(DICT_ZSTD, &with_dict, text.len() as u64).unwrap(),
            text
        );
    }

    #[test]
    fn derivation_names_a_range_of_the_base() {
        let base: Vec<u8> = (0..10_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let region = &base[1234..5678];
        let payload = encode_with_base(DERIVATION, region, &base).unwrap();
        assert!(payload.len() < 10);
        assert_eq!(
            decode_with_base(DERIVATION, &payload, &base, region.len() as u64).unwrap(),
            region
        );
        assert!(
            decode_with_base(DERIVATION, &derivation_payload(9_000, 2_000), &base, 2_000).is_err()
        );
        assert_eq!(
            decode_codec(DERIVATION, &payload, 4444),
            Err(CodecError::NeedsBase(DERIVATION))
        );
    }

    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn post_samples() -> Vec<Vec<u8>> {
        let topics = ["rain", "sun", "code", "music"];
        (0..400u32)
            .map(|i| {
                format!(
                    "{{\"kind\":\"post\",\"id\":{i},\"author\":\"user{}\",\"text\":\"note number {} about {}\",\"tags\":[\"t{}\",\"bud\"]}}",
                    i % 17,
                    i * 7,
                    topics[(i % 4) as usize],
                    i % 5
                )
                .into_bytes()
            })
            .collect()
    }

    /// The pinned vector of codec 12: a post coded against the frozen class
    /// dictionary, a zstd dictionary like any shared one. Decoding is the
    /// frozen side, so the vector holds whatever encoder wrote it.
    #[test]
    fn a_shared_dictionary_payload_decodes_to_its_pinned_vector() {
        let content: &[u8] = br#"{"kind":"post","author":"budlum","text":"a small post coded against a shared dictionary","tags":["bud","dictionary"]}"#;
        let payload = from_hex(
            "0c28b52ffd036871813516550200f3c2085ce468316170ca5bd7a7ec8ced87dbb3cbe76bbd1c3a6683c9d882181346d6a9c26c110df01e0c4120991eb311309117b41871c516757a1caf04e7ea3f4039689f43950176dd04",
        );
        let len = content.len() as u64;
        assert!(is_shared_dictionary(SMALL_TEXT_DICT));
        assert_eq!(
            decode_with_base(SHARED_DICTIONARY, &payload, SMALL_TEXT_DICT, len).unwrap(),
            content
        );
        // The encoder's own output opens the same way.
        let fresh = encode_with_base(SHARED_DICTIONARY, content, SMALL_TEXT_DICT).unwrap();
        assert_eq!(
            decode_with_base(SHARED_DICTIONARY, &fresh, SMALL_TEXT_DICT, len).unwrap(),
            content
        );
        // Another dictionary does not open it, bytes that are no dictionary
        // are refused on both sides, and codec 12 never decodes alone.
        let samples = post_samples();
        let refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
        let other = train_shared_dictionary(&refs, 4096).unwrap();
        assert!(decode_with_base(SHARED_DICTIONARY, &payload, &other, len).is_err());
        assert!(!is_shared_dictionary(b"plain bytes, not a dictionary"));
        assert!(decode_with_base(
            SHARED_DICTIONARY,
            &payload,
            b"plain bytes, not a dictionary",
            len
        )
        .is_err());
        assert!(encode_with_base(SHARED_DICTIONARY, content, b"plain bytes").is_err());
        assert_eq!(
            decode_codec(SHARED_DICTIONARY, &payload, len),
            Err(CodecError::NeedsBase(SHARED_DICTIONARY))
        );
        assert!(crate::decode(SHARED_DICTIONARY, &payload, len).is_err());
        // A stream longer or shorter than declared is refused.
        assert!(decode_with_base(SHARED_DICTIONARY, &payload, SMALL_TEXT_DICT, len - 1).is_err());
        assert!(decode_with_base(SHARED_DICTIONARY, &payload, SMALL_TEXT_DICT, len + 1).is_err());
        assert!(decode_with_base(
            SHARED_DICTIONARY,
            &payload[..payload.len() - 4],
            SMALL_TEXT_DICT,
            len
        )
        .is_err());
    }

    #[test]
    fn a_trained_dictionary_shrinks_small_objects_of_its_kind() {
        let samples = post_samples();
        let refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
        let dictionary = train_shared_dictionary(&refs, 4096).unwrap();
        assert!(dictionary.len() <= 4096);
        assert!(is_shared_dictionary(&dictionary));
        let post: &[u8] = br#"{"kind":"post","id":9001,"author":"user3","text":"note number 63007 about code","tags":["t1","bud"]}"#;
        let coded = encode_with_base(SHARED_DICTIONARY, post, &dictionary).unwrap();
        let alone = crate::select(post).payload.len();
        assert!(
            coded.len() * 2 < alone,
            "{} bytes against the dictionary, {alone} alone",
            coded.len()
        );
        assert_eq!(
            decode_with_base(SHARED_DICTIONARY, &coded, &dictionary, post.len() as u64).unwrap(),
            post
        );
        // Too few samples train nothing, and a dictionary is capped.
        assert!(train_shared_dictionary(&[b"one".as_slice()], 4096).is_err());
        assert!(!is_shared_dictionary(&vec![
            0u8;
            SHARED_DICTIONARY_MAX_BYTES + 1
        ]));
    }

    #[test]
    fn a_version_delta_stores_only_what_changed() {
        let base: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let mut next = base.clone();
        next[50_000..50_010].copy_from_slice(b"0123456789");
        next.splice(120_000..120_000, b"inserted text".iter().copied());
        let payload = encode_with_base(VERSION_DELTA, &next, &base).unwrap();
        assert!(payload.len() < 200, "{}", payload.len());
        assert_eq!(
            decode_with_base(VERSION_DELTA, &payload, &base, next.len() as u64).unwrap(),
            next
        );
        // Against another base the copies land elsewhere or outside: refused or different.
        let other = vec![0u8; 1_000];
        assert!(decode_with_base(VERSION_DELTA, &payload, &other, next.len() as u64).is_err());
    }
}
