//! B.U.D. A0: the codec registry.
//!
//! A0 finds the shortest complete representation of the content: the
//! payload of the object. Each codec is a registered, frozen representation.
//! Only the decoder is frozen: compressor output may change between versions,
//! but every payload a past encoder wrote decodes the same way forever.
//!
//! A codec id's name describes its bit stream. An id whose algorithm is not
//! implemented is reserved, never approximated: see [`registry`].
//!
//! Size: a codec stream decodes at most [`MAX_BLOCK_BYTES`] at a time. Raw
//! content has no limit (the payload is the content, already in hand), and
//! content above one block is carried in the block frame (id 27): independent
//! blocks of at most 8 MiB, each with its own codec, decoded one by one. The
//! sealed and the public path share this decoder. Content that repeats
//! bytes of other objects is carried in the reference map (id 28, [`map`]):
//! copies of byte ranges of named bases and coded literals, decoded as a
//! stream against a base reader. Selection never picks it.
//!
//! Selection: deterministic. The content's magic bytes route it to its
//! candidates (JPEG to the JPEG codec, small text to the dictionary codec,
//! JSON lines to the line-columnar codec, everything to zstd). Three 64 KiB
//! samples (start, middle, end) are tried with fast zstd first: above a 0.97
//! ratio, with no format-specific candidate, the content stays raw. Every
//! candidate is decoded and compared with the content before it counts; the
//! smallest verified candidate wins and a tie goes to the smaller id.
//!
//! The decoders are pure Rust because content is decoded on the viewer's
//! device. A decoder never writes more than the declared content length and
//! refuses a stream that would.

use std::io::Read;

/// A codec id.
pub type CodecId = u16;

pub mod codecs;
pub mod jpeg;
pub mod map;
mod rc;
pub mod registry;

pub use codecs::{decode_with_base, decode_with_base_at, encode_with_base, BaseAt};
pub use map::{
    decode_map, map_bases, map_content_len, walk_map, BaseReader, MapEntry, MapSummary, MapWriter,
    REFERENCE_MAP,
};

/// Raw: the payload is the content.
pub const RAW: CodecId = 0;
/// zstd.
pub const ZSTD: CodecId = 1;
/// Lossless JPEG recompression.
pub const JPEG: CodecId = 5;
/// The block frame.
pub const BLOCK_FRAME: CodecId = 27;

/// The zstd window: 2^23 bytes, so a phone decodes with at most 8 MiB of
/// history.
pub const ZSTD_WINDOW_LOG: u32 = 23;

/// The most one codec stream decodes: 8 MiB, one block. Raw content is not
/// bounded by it; larger content travels in the block frame.
pub const MAX_BLOCK_BYTES: u64 = 8 << 20;

/// The level of the probe.
const PROBE_LEVEL: i32 = 3;
/// The level of the stored candidate.
pub const STORE_LEVEL: i32 = 19;
/// The level of the sampled trial.
const SAMPLE_LEVEL: i32 = 1;
/// The size of one sample of the sampled trial.
const SAMPLE_BYTES: usize = 64 << 10;
/// The sampled trial keeps content raw above this ratio, in percent.
const SAMPLE_RAW_PERCENT: u64 = 97;

/// The version byte of the block frame.
/// The block frame's format version.
pub const FRAME_VERSION: u8 = 1;

/// Why a payload did not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    /// The codec is not open in this registry.
    Unknown(CodecId),
    /// The codec decodes against a base: use [`decode_with_base`].
    NeedsBase(CodecId),
    /// The stream is malformed.
    Malformed(String),
    /// The stream decodes to more than the declared length.
    TooLong { max: u64 },
    /// The stream decodes to fewer bytes than declared.
    TooShort { want: u64, got: u64 },
    /// The encoder failed.
    Encode(String),
}

/// Whether `id` decodes in this registry.
#[must_use]
pub const fn is_open(id: CodecId) -> bool {
    registry::is_open_row(id)
}

/// Whether new testnet objects may select `id` at launch.
///
/// Expansion codecs remain decodable so historical or explicitly activated
/// data can be read, but they are not admitted into public-testnet consensus
/// until their activation gate is set.
#[must_use]
pub const fn is_open_on_testnet(id: CodecId) -> bool {
    is_open(id) && !matches!(id, 7 | 8)
}

/// Check that `out` is exactly `content_len` bytes.
pub(crate) fn exact_len(out: Vec<u8>, content_len: u64) -> Result<Vec<u8>, CodecError> {
    let got = out.len() as u64;
    if got > content_len {
        return Err(CodecError::TooLong { max: content_len });
    }
    if got < content_len {
        return Err(CodecError::TooShort {
            want: content_len,
            got,
        });
    }
    Ok(out)
}

/// Decode one stream that is not a frame.
fn decode_stream(codec: CodecId, payload: &[u8], content_len: u64) -> Result<Vec<u8>, CodecError> {
    if codec == RAW {
        // The payload is the content: nothing to inflate, nothing to bound.
        return exact_len(payload.to_vec(), content_len);
    }
    if content_len > MAX_BLOCK_BYTES {
        return Err(CodecError::TooLong {
            max: MAX_BLOCK_BYTES,
        });
    }
    let out = match codec {
        ZSTD => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(payload)
                .map_err(|e| CodecError::Malformed(e.to_string()))?;
            let cap = usize::try_from(content_len)
                .map_err(|_| CodecError::TooLong { max: content_len })?;
            let mut out = Vec::with_capacity(cap.min(1 << 20));
            // One byte past the declared length detects a longer stream.
            (&mut dec)
                .take(content_len.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|e| CodecError::Malformed(e.to_string()))?;
            out
        }
        BLOCK_FRAME => {
            return Err(CodecError::Malformed(String::from(
                "a frame inside a frame",
            )))
        }
        REFERENCE_MAP => return Err(CodecError::NeedsBase(REFERENCE_MAP)),
        id if is_open(id) => codecs::decode_codec(id, payload, content_len)?,
        other => return Err(CodecError::Unknown(other)),
    };
    exact_len(out, content_len)
}

/// One block of a frame: its codec, its content length and its payload.
struct FrameBlock<'a> {
    /// The block's codec.
    pub codec: CodecId,
    /// The block's content length.
    pub len: u64,
    /// The block's payload.
    pub payload: &'a [u8],
}

/// Read a block frame against a declared content length: every block, in
/// order, with its declared length checked.
///
/// # Errors
///
/// [`CodecError::Malformed`] for a frame that does not cover exactly
/// `content_len` bytes in blocks of its declared size.
fn frame_blocks(payload: &[u8], content_len: u64) -> Result<Vec<FrameBlock<'_>>, CodecError> {
    let bad = |why: &str| CodecError::Malformed(format!("block frame: {why}"));
    if payload.first().copied() != Some(BLOCK_FRAME as u8)
        || payload.get(1).copied() != Some(FRAME_VERSION)
    {
        return Err(bad("tag"));
    }
    let size_bytes = payload.get(2..6).ok_or_else(|| bad("truncated"))?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(size_bytes);
    let block = u64::from(u32::from_le_bytes(arr));
    if block == 0 || block > MAX_BLOCK_BYTES {
        return Err(bad("block size"));
    }
    if content_len == 0 {
        return Err(bad("empty content is raw"));
    }
    let count = content_len.div_ceil(block);
    let mut blocks = Vec::with_capacity(usize::try_from(count.min(1 << 16)).unwrap_or(0));
    let mut pos = 6usize;
    for i in 0..count {
        let header = payload
            .get(pos..pos + 6)
            .ok_or_else(|| bad("truncated block"))?;
        let codec = CodecId::from_le_bytes([header[0], header[1]]);
        let len = usize::try_from(u32::from_le_bytes([
            header[2], header[3], header[4], header[5],
        ]))
        .map_err(|_| bad("length"))?;
        pos += 6;
        let body = payload
            .get(pos..pos + len)
            .ok_or_else(|| bad("truncated block"))?;
        pos += len;
        if codec == BLOCK_FRAME
            || codec == REFERENCE_MAP
            || !is_open(codec)
            || matches!(
                codec,
                codecs::DERIVATION | codecs::VERSION_DELTA | codecs::SHARED_DICTIONARY
            )
        {
            return Err(bad("block codec"));
        }
        let block_len = if i + 1 == count {
            content_len - block * (count - 1)
        } else {
            block
        };
        blocks.push(FrameBlock {
            codec,
            len: block_len,
            payload: body,
        });
    }
    if pos != payload.len() {
        return Err(bad("trailing bytes"));
    }
    Ok(blocks)
}

/// Decode one block of a block frame, read on its own: the codecs a frame
/// may carry, each to exactly `len` bytes. A streaming reader decodes a
/// frame's blocks as they arrive with this.
///
/// # Errors
///
/// [`CodecError`] for a codec a frame does not carry, or a block that does
/// not decode to `len` bytes.
pub fn decode_frame_block(codec: CodecId, payload: &[u8], len: u64) -> Result<Vec<u8>, CodecError> {
    if codec == BLOCK_FRAME
        || codec == REFERENCE_MAP
        || !is_open(codec)
        || matches!(
            codec,
            codecs::DERIVATION | codecs::VERSION_DELTA | codecs::SHARED_DICTIONARY
        )
        || len == 0
        || len > MAX_BLOCK_BYTES
    {
        return Err(CodecError::Malformed(String::from(
            "block frame: block codec",
        )));
    }
    decode_stream(codec, payload, len)
}

/// Decode `payload` with `codec` block by block, handing each decoded block
/// to `sink` in order: a viewer can write it out without holding the whole
/// content. Each block is bounded by [`MAX_BLOCK_BYTES`].
///
/// # Errors
///
/// [`CodecError`] for an unknown codec, a malformed stream, a length that is
/// not `content_len`, or an error from `sink`.
fn decode_into(
    codec: CodecId,
    payload: &[u8],
    content_len: u64,
    mut sink: impl FnMut(&[u8]) -> Result<(), CodecError>,
) -> Result<(), CodecError> {
    if codec != BLOCK_FRAME {
        return sink(&decode_stream(codec, payload, content_len)?);
    }
    for block in frame_blocks(payload, content_len)? {
        sink(&decode_stream(block.codec, block.payload, block.len)?)?;
    }
    Ok(())
}

/// Decode `payload` with `codec` to exactly `content_len` bytes.
///
/// # Errors
///
/// [`CodecError`] for an unknown codec, a malformed stream, or a stream
/// whose length is not `content_len`. The output never grows past
/// `content_len`, whatever the stream claims.
pub fn decode(codec: CodecId, payload: &[u8], content_len: u64) -> Result<Vec<u8>, CodecError> {
    if codec != BLOCK_FRAME {
        return decode_stream(codec, payload, content_len);
    }
    let cap = usize::try_from(content_len).map_err(|_| CodecError::TooLong { max: content_len })?;
    let mut out = Vec::with_capacity(cap.min(1 << 24));
    decode_into(codec, payload, content_len, |block| {
        out.extend_from_slice(block);
        Ok(())
    })?;
    exact_len(out, content_len)
}

/// Encode with zstd. `long_range` turns on long distance matching and the
/// fixed window: the stored candidate uses it, the quick probe does not.
pub(crate) fn zstd_encode(
    content: &[u8],
    level: i32,
    long_range: bool,
) -> Result<Vec<u8>, CodecError> {
    let mut enc = zstd::stream::Encoder::new(Vec::new(), level)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    if long_range {
        enc.long_distance_matching(true)
            .map_err(|e| CodecError::Encode(e.to_string()))?;
        enc.window_log(ZSTD_WINDOW_LOG)
            .map_err(|e| CodecError::Encode(e.to_string()))?;
    } else {
        enc.window_log(19)
            .map_err(|e| CodecError::Encode(e.to_string()))?;
    }
    enc.include_checksum(false)
        .map_err(|e| CodecError::Encode(e.to_string()))?;
    std::io::Write::write_all(&mut enc, content).map_err(|e| CodecError::Encode(e.to_string()))?;
    enc.finish().map_err(|e| CodecError::Encode(e.to_string()))
}

/// The sampled trial: three samples of [`SAMPLE_BYTES`] (start, middle,
/// end; the whole content when it is smaller than three) under fast zstd.
/// `true` when they compress to more than [`SAMPLE_RAW_PERCENT`] percent:
/// the general compressors are not worth running.
#[must_use]
fn sampled_incompressible(content: &[u8]) -> bool {
    if content.is_empty() {
        return true;
    }
    let samples: Vec<&[u8]> = if content.len() <= 3 * SAMPLE_BYTES {
        vec![content]
    } else {
        let mid = content.len() / 2 - SAMPLE_BYTES / 2;
        vec![
            &content[..SAMPLE_BYTES],
            &content[mid..mid + SAMPLE_BYTES],
            &content[content.len() - SAMPLE_BYTES..],
        ]
    };
    let mut total = 0u64;
    let mut packed = 0u64;
    for sample in samples {
        total += sample.len() as u64;
        packed += zstd_encode(sample, SAMPLE_LEVEL, false)
            .map_or(sample.len() as u64, |p| p.len() as u64);
    }
    packed * 100 > total * SAMPLE_RAW_PERCENT
}

/// Whether the start of `content` reads as text: no NUL, and at most one byte
/// in twenty outside printable ASCII, whitespace and UTF-8 sequences.
fn looks_like_text(content: &[u8]) -> bool {
    let head = &content[..content.len().min(4096)];
    if head.is_empty() || head.contains(&0) {
        return false;
    }
    let odd = head
        .iter()
        .filter(|&&b| b < 0x09 || (0x0E..0x20).contains(&b) || b == 0x7F)
        .count();
    odd * 20 <= head.len()
}

/// The candidates of `content` by its magic bytes, format-specific first.
#[must_use]
pub fn route(content: &[u8]) -> &'static [CodecId] {
    if jpeg::looks_like_jpeg(content) {
        return &[JPEG, ZSTD];
    }
    if looks_like_text(content) {
        if content.len() <= codecs::SMALL_OBJECT_MAX_BYTES {
            return &[codecs::DICT_ZSTD, ZSTD];
        }
        let first = content.iter().copied().find(|b| !b.is_ascii_whitespace());
        if matches!(first, Some(b'{' | b'[')) && content.contains(&b'\n') {
            return &[codecs::LINE_COLUMNAR, ZSTD];
        }
    }
    &[ZSTD]
}

/// The selected codec and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// The codec.
    pub codec: CodecId,
    /// The payload.
    pub payload: Vec<u8>,
}

/// Pick the shortest verified representation of `content`. An encoder
/// failure only drops that candidate; raw always remains. Content above one
/// block is framed, each block selected on its own.
#[must_use]
pub fn select(content: &[u8]) -> Selected {
    if content.len() as u64 > MAX_BLOCK_BYTES {
        return select_framed(content);
    }
    select_block(content)
}

fn select_framed(content: &[u8]) -> Selected {
    let raw = || Selected {
        codec: RAW,
        payload: content.to_vec(),
    };
    let Ok(block) = usize::try_from(MAX_BLOCK_BYTES) else {
        return raw();
    };
    let mut payload = vec![BLOCK_FRAME as u8, FRAME_VERSION];
    payload.extend_from_slice(&(block as u32).to_le_bytes());
    for chunk in content.chunks(block) {
        let s = select_block(chunk);
        let Ok(len) = u32::try_from(s.payload.len()) else {
            return raw();
        };
        payload.extend_from_slice(&s.codec.to_le_bytes());
        payload.extend_from_slice(&len.to_le_bytes());
        payload.extend_from_slice(&s.payload);
        if payload.len() >= content.len() {
            return raw();
        }
    }
    Selected {
        codec: BLOCK_FRAME,
        payload,
    }
}

fn select_block(content: &[u8]) -> Selected {
    let raw = Selected {
        codec: RAW,
        payload: content.to_vec(),
    };
    if content.is_empty() {
        return raw;
    }
    let candidates = route(content);
    let format_specific = candidates.first() != Some(&ZSTD);
    if !format_specific && sampled_incompressible(content) {
        return raw;
    }
    let len = content.len() as u64;
    let verified = |codec: CodecId, payload: Vec<u8>| -> Option<Selected> {
        (decode(codec, &payload, len).ok()? == content).then_some(Selected { codec, payload })
    };
    let mut best = raw.clone();
    let consider = |c: Selected, best: &mut Selected| {
        if c.payload.len() < best.payload.len()
            || (c.payload.len() == best.payload.len() && c.codec < best.codec)
        {
            *best = c;
        }
    };
    if let Some(probe) = zstd_encode(content, PROBE_LEVEL, false)
        .ok()
        .and_then(|p| verified(ZSTD, p))
    {
        consider(probe, &mut best);
    }
    // Quick probe: a gain of 5 % or less does not justify the slow levels.
    let gain_ok = u128::from(best.payload.len() as u64) * 100 < u128::from(len) * 95;
    for &cid in candidates {
        let specific = cid != ZSTD && cid == candidates[0] && format_specific;
        if !gain_ok && !specific {
            continue;
        }
        let encoded = if cid == ZSTD {
            zstd_encode(content, STORE_LEVEL, true)
        } else {
            codecs::encode_codec(cid, content)
        };
        if let Some(c) = encoded.ok().and_then(|p| verified(cid, p)) {
            consider(c, &mut best);
        }
    }
    if best.payload.len() >= raw.payload.len() {
        return raw;
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(n: usize) -> Vec<u8> {
        b"Budlum stores the shortest complete representation. "
            .iter()
            .copied()
            .cycle()
            .take(n)
            .collect()
    }

    fn noise(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// The adaptive range coder, by its id in the registry.
    const CONTEXT_MIX_ID: CodecId = 8;

    /// A context-mix stream the way a hostile writer builds it: the header names a length,
    /// the four bytes of coder state are zero, and nothing else follows.
    fn hollow_context_mix(declared: u32) -> Vec<u8> {
        let tag = codecs::encode_codec(CONTEXT_MIX_ID, b"x").unwrap()[0];
        let mut payload = vec![tag];
        payload.extend_from_slice(&declared.to_le_bytes());
        payload.extend_from_slice(&[0u8; 4]);
        payload
    }

    /// The declared length used to decide the work: the decoder read past the end of the
    /// payload as zero bytes, so a nine byte object cost a megabyte of decoding, and up to
    /// the 64 MiB ceiling.
    #[test]
    fn a_declared_length_the_stream_cannot_back_is_refused() {
        let declared = 1u32 << 20;
        let hollow = hollow_context_mix(declared);
        assert_eq!(hollow.len(), 9);
        match decode(CONTEXT_MIX_ID, &hollow, u64::from(declared)) {
            Err(CodecError::TooShort { want, got }) => {
                assert_eq!(want, u64::from(declared));
                assert!(
                    got < 1 << 16,
                    "the decoder stopped after {got} bytes, which is what nine coded bytes can say"
                );
            }
            other => panic!("a hollow stream must be refused as too short: {other:?}"),
        }
    }

    /// A stream cut anywhere inside its tail used to decode to the right length with the
    /// missing bytes read as zeros: either silently different content, or the same content
    /// from a payload that was never the stored one.
    #[test]
    fn a_context_mix_stream_that_loses_its_tail_is_refused() {
        for content in [text(4096), noise(3000), vec![0u8; 5000]] {
            let len = content.len() as u64;
            let encoded = codecs::encode_codec(CONTEXT_MIX_ID, &content).unwrap();
            assert_eq!(decode(CONTEXT_MIX_ID, &encoded, len).unwrap(), content);
            for cut in [1usize, 2, 3, 4, 5, 8] {
                let short = &encoded[..encoded.len() - cut];
                assert!(
                    decode(CONTEXT_MIX_ID, short, len).is_err(),
                    "{cut} bytes of {len} cut from the tail must be refused"
                );
            }
        }
    }

    /// Some contents drive the coder's range to zero. The encoder used to
    /// write bytes forever on them; now it either refuses or round trips.
    #[test]
    fn a_context_mix_encoder_out_of_range_refuses_instead_of_running_on() {
        let content = noise(1 << 20);
        let mut refused = 0usize;
        for piece in content.chunks(1 << 17) {
            match codecs::encode_codec(CONTEXT_MIX_ID, piece) {
                Ok(encoded) => assert_eq!(
                    decode(CONTEXT_MIX_ID, &encoded, piece.len() as u64).unwrap(),
                    piece
                ),
                Err(CodecError::Encode(_)) => refused += 1,
                Err(other) => panic!("unexpected refusal: {other:?}"),
            }
        }
        assert!(refused > 0, "no piece reached the zero range");
    }

    /// The control for the two tests above: no stream the encoder writes reads past its own
    /// last byte, so refusing at the end of the payload never refuses a real object.
    #[test]
    fn every_context_mix_stream_the_encoder_writes_decodes() {
        let contents: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0x7f],
            (0u8..=254).collect(),
            text(100_000),
            noise(20_000),
            vec![0u8; 70_000],
            vec![0xffu8; 33_333],
            (0..40_000usize).map(|i| (i % 2) as u8 * 255).collect(),
            (0..40_000usize).map(|i| (i / 97 % 251) as u8).collect(),
        ];
        for content in contents {
            let encoded = codecs::encode_codec(CONTEXT_MIX_ID, &content).unwrap();
            assert_eq!(
                decode(CONTEXT_MIX_ID, &encoded, content.len() as u64).unwrap(),
                content,
                "{} bytes did not round trip",
                content.len()
            );
        }
    }

    #[test]
    fn text_selects_zstd_and_round_trips() {
        let c = text(100_000);
        let s = select(&c);
        assert_ne!(s.codec, RAW);
        assert!(s.payload.len() * 20 < c.len(), "{}", s.payload.len());
        assert_eq!(decode(s.codec, &s.payload, c.len() as u64).unwrap(), c);
    }

    #[test]
    fn random_bytes_stay_raw() {
        let c = noise(50_000);
        assert!(sampled_incompressible(&c));
        assert_eq!(select(&c).codec, RAW);
        assert_eq!(select(b"").codec, RAW);
        let big = noise(400_000);
        assert!(
            sampled_incompressible(&big),
            "three samples of noise stay raw"
        );
        assert_eq!(select(&big).codec, RAW);
    }

    /// A byte counter has the highest byte entropy there is and almost no
    /// information: the old entropy gate kept it raw, the sampled trial does not.
    #[test]
    fn a_counter_is_compressed_though_its_byte_entropy_is_eight_bits() {
        let counter: Vec<u8> = (0..=255u8).cycle().take(1 << 20).collect();
        assert!(!sampled_incompressible(&counter));
        let s = select(&counter);
        assert_ne!(s.codec, RAW);
        assert!(s.payload.len() * 100 < counter.len(), "{}", s.payload.len());
        assert_eq!(
            decode(s.codec, &s.payload, counter.len() as u64).unwrap(),
            counter
        );
    }

    /// Raw content is the payload: it has no size limit, sealed or public.
    #[test]
    fn raw_decodes_past_one_block_and_past_64_mib() {
        let len = (64usize << 20) + 1;
        let content = vec![7u8; len];
        assert_eq!(decode(RAW, &content, len as u64).unwrap().len(), len);
        assert!(matches!(
            decode(RAW, &content, len as u64 + 1),
            Err(CodecError::TooShort { .. })
        ));
    }

    /// Content above one block is framed; each block is bounded, the content
    /// is not. Zeros keep the same ratio at one block and at eight.
    #[test]
    fn content_above_one_block_round_trips_in_the_frame() {
        let one = vec![0u8; MAX_BLOCK_BYTES as usize];
        let one_sel = select(&one);
        assert_eq!(one_sel.codec, ZSTD);
        let big_len = (64usize << 20) + 1;
        let big = vec![0u8; big_len];
        let s = select(&big);
        assert_eq!(s.codec, BLOCK_FRAME);
        assert_eq!(decode(s.codec, &s.payload, big_len as u64).unwrap(), big);
        let blocks = frame_blocks(&s.payload, big_len as u64).unwrap();
        assert_eq!(blocks.len(), 9);
        assert_eq!(blocks.last().unwrap().len, 1);
        // Ratio per block: within a few bytes of framing of the single block.
        let per_block = (s.payload.len() - 6) / 8;
        assert!(
            per_block <= one_sel.payload.len() + 16,
            "{per_block} vs {}",
            one_sel.payload.len()
        );
        // Streaming: blocks arrive in order, none above one block.
        let mut seen = 0u64;
        decode_into(s.codec, &s.payload, big_len as u64, |b| {
            assert!(b.len() as u64 <= MAX_BLOCK_BYTES);
            seen += b.len() as u64;
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, big_len as u64);
    }

    #[test]
    fn a_frame_that_does_not_cover_its_content_is_refused() {
        let content = vec![1u8; 3 * 1024];
        let block = |codec: CodecId, payload: &[u8]| {
            let mut b = codec.to_le_bytes().to_vec();
            b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            b.extend_from_slice(payload);
            b
        };
        let mut frame = vec![BLOCK_FRAME as u8, FRAME_VERSION];
        frame.extend_from_slice(&1024u32.to_le_bytes());
        for _ in 0..3 {
            frame.extend(block(RAW, &content[..1024]));
        }
        assert_eq!(decode(BLOCK_FRAME, &frame, 3 * 1024).unwrap(), content);
        assert!(
            decode(BLOCK_FRAME, &frame, 3 * 1024 + 1).is_err(),
            "a block is missing"
        );
        assert!(
            decode(BLOCK_FRAME, &frame, 2 * 1024).is_err(),
            "a block too many"
        );
        let mut trailing = frame.clone();
        trailing.push(0);
        assert!(decode(BLOCK_FRAME, &trailing, 3 * 1024).is_err());
        let mut nested = frame[..6].to_vec();
        nested.extend(block(BLOCK_FRAME, &frame));
        assert!(decode(BLOCK_FRAME, &nested, 1024).is_err());
        let mut based = frame[..6].to_vec();
        based.extend(block(
            codecs::DERIVATION,
            &codecs::derivation_payload(0, 1024),
        ));
        assert!(decode(BLOCK_FRAME, &based, 1024).is_err());
        let mut oversized = vec![BLOCK_FRAME as u8, FRAME_VERSION];
        oversized.extend_from_slice(&((MAX_BLOCK_BYTES as u32) + 1).to_le_bytes());
        assert!(decode(BLOCK_FRAME, &oversized, 10).is_err());
    }

    #[test]
    fn magic_bytes_route_the_candidates() {
        let jpeg = jpeg::tests::synthetic_jpeg(64, 64, 0, 9);
        assert_eq!(route(&jpeg), &[JPEG, ZSTD]);
        let s = select(&jpeg);
        assert_eq!(s.codec, JPEG, "the JPEG codec beats zstd on a JPEG");
        assert_eq!(
            decode(s.codec, &s.payload, jpeg.len() as u64).unwrap(),
            jpeg
        );
        assert_eq!(route(b"a small note"), &[codecs::DICT_ZSTD, ZSTD]);
        let lines: Vec<u8> = (0..2_000)
            .flat_map(|i| format!("{{\"id\":{i},\"ok\":true}}\n").into_bytes())
            .collect();
        assert_eq!(route(&lines), &[codecs::LINE_COLUMNAR, ZSTD]);
        assert_eq!(route(&noise(100)), &[ZSTD]);
    }

    #[test]
    fn the_decoder_never_writes_past_the_declared_length() {
        let c = text(10_000);
        let s = zstd_encode(&c, 3, false).unwrap();
        assert_eq!(
            decode(ZSTD, &s, 9_999),
            Err(CodecError::TooLong { max: 9_999 })
        );
        assert!(matches!(
            decode(ZSTD, &s, 10_001),
            Err(CodecError::TooShort { .. })
        ));
        assert!(matches!(
            decode(ZSTD, b"not zstd", 8),
            Err(CodecError::Malformed(_))
        ));
        assert_eq!(
            decode(registry::RESERVED_ID, b"", 0),
            Err(CodecError::Unknown(registry::RESERVED_ID))
        );
        assert!(!is_open(registry::RESERVED_ID));
        assert!(
            !is_open(2),
            "LZMA2 is reserved until a real xz stream exists"
        );
    }

    #[test]
    fn a_small_bomb_is_refused_without_growing() {
        // 64 MiB of zeros compresses to a few kilobytes; declared as 1 KiB it
        // is refused after at most 1 KiB + 1 of output.
        let bomb = zstd_encode(&vec![0u8; 64 << 20], 3, false).unwrap();
        assert!(bomb.len() < 64 << 10);
        assert_eq!(
            decode(ZSTD, &bomb, 1024),
            Err(CodecError::TooLong { max: 1024 })
        );
    }

    /// Bytes drawn uniformly from a two-hundred-symbol alphabet. The byte
    /// entropy sits just under the ceiling, so the general compressors run,
    /// and there is almost no local match structure for a quick compressor.
    fn small_alphabet(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let b = (x >> 24) as u8;
            if b < 200 {
                out.push(b);
            }
        }
        out
    }

    #[test]
    fn bud_codec_vectors() {
        // Frozen decoder vectors: payloads that never change decode to the
        // content they carry. The raw codec is the content itself.
        assert_eq!(decode(RAW, b"hello", 5).unwrap(), b"hello".to_vec());
        assert_eq!(decode(RAW, b"", 0).unwrap(), Vec::<u8>::new());
        // A zstd frame with one raw block: magic, a frame header with a
        // single segment and a one-byte content size, a last raw block
        // header of five bytes, then the five literal bytes.
        let frame: [u8; 14] = [
            0x28, 0xB5, 0x2F, 0xFD, // magic
            0x20, // single segment, one-byte content size
            0x05, // content size 5
            0x29, 0x00, 0x00, // last block, raw, size 5
            b'h', b'e', b'l', b'l', b'o',
        ];
        assert_eq!(decode(ZSTD, &frame, 5).unwrap(), b"hello".to_vec());

        // The open set is exactly the codecs that implement their name.
        let open: Vec<CodecId> = registry::REGISTER
            .iter()
            .filter(|row| row.state == registry::CodecState::Open)
            .map(|row| row.id)
            .collect();
        assert_eq!(open, vec![0, 1, 3, 4, 5, 7, 8, 10, 11, 12, 27, 28]);
        let sample = text(1_024);
        for &cid in &[0, 1, 3, 4, 7, 8] {
            let encoded = codecs::encode_codec(cid, &sample).expect("encode open codec");
            let decoded = decode(cid, &encoded, sample.len() as u64).expect("decode open codec");
            assert_eq!(decoded, sample, "round-trip mismatch for codec {cid}");
        }
        assert!(
            codecs::encode_codec(JPEG, &sample).is_err(),
            "text is not a JPEG"
        );
    }

    #[test]
    fn bud_fast_probe_skips_slow_candidates() {
        // Two copies of the same low-entropy block, one megabyte apart. The
        // byte entropy is under the ceiling, so the general compressors run.
        // The quick probe is plain zstd and only sees its own window, so it
        // gains less than five percent; the slow long-range candidate must
        // then not run. It would halve the payload through the far copy.
        let half = small_alphabet(1 << 20);
        let mut content = half.clone();
        content.extend_from_slice(&half);
        let probe = zstd_encode(&content, PROBE_LEVEL, false).unwrap();
        let gain_over_five_percent = (probe.len() as u64) * 100 < (content.len() as u64) * 95;
        assert!(
            !gain_over_five_percent,
            "the fixture must sit in the five percent skip branch"
        );
        let selected = select(&content);
        assert!(
            selected.codec == RAW || selected.codec == ZSTD,
            "the slow candidates must not run"
        );
        assert!(
            selected.payload.len() * 2 >= content.len(),
            "the long-range candidate ran: the payload is near half the content"
        );
        assert!(
            selected.payload == probe || selected.payload == content,
            "selection holds the probe candidate or raw, nothing else"
        );
    }

    #[test]
    fn a_codec_stream_is_bounded_by_one_block() {
        let tiny = zstd_encode(&vec![0u8; 4096], 3, false).unwrap();
        assert_eq!(
            decode(ZSTD, &tiny, MAX_BLOCK_BYTES + 1),
            Err(CodecError::TooLong {
                max: MAX_BLOCK_BYTES
            })
        );
        assert_eq!(decode(RAW, b"hello", 5).unwrap(), b"hello");
    }
}
