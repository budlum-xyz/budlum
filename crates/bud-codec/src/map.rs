//! Codec 28: the reference map.
//!
//! A map is content written as a sequence of entries: a copy of a byte
//! range of one of its named bases, or a literal block coded with a codec
//! that needs no base. The bases are named by the digest of their content
//! id, so a map describes itself: a reader finds each base from its digest
//! without a chain record.
//!
//! ```text
//! payload = 0x1C 0x01 base_count base_digest[32] * base_count
//!           entry_count entry * entry_count
//! entry   = 0x00 base_index base_offset len hint
//!         | 0x01 len codec(u16 LE) coded_len coded[coded_len]
//! ```
//!
//! Every integer is the shortest LEB128 varint. The decoder streams: it
//! reads the entries in order, passes a copy through from the base reader in
//! pieces and decodes one literal block at a time, so its memory is bounded
//! by the largest literal block and grows with neither the entry count nor
//! the content length. `hint` only speeds a reader up: a wrong hint yields
//! wrong bytes, which the caller's content id check refuses; a reader that
//! ignores it is still correct.

use crate::{codecs, CodecError, CodecId, BLOCK_FRAME, MAX_BLOCK_BYTES};
use std::io::{Read, Write};

/// The reference map codec id.
pub const REFERENCE_MAP: CodecId = 28;

/// The map format's version byte.
const MAP_VERSION: u8 = 1;

/// The most bases one map names.
pub const MAX_MAP_BASES: u64 = 1_024;

/// The most coded bytes one literal carries: a literal decodes to at most
/// one block, and no open codec doubles a block.
const MAX_LITERAL_CODED: u64 = 2 * MAX_BLOCK_BYTES;

/// Bytes passed from a base reader to the writer at a time.
const COPY_CHUNK: usize = 64 << 10;

const COPY_TAG: u8 = 0;
const LITERAL_TAG: u8 = 1;

/// A base's content, read by range. `base_index` is the base's place in the
/// map's base list.
pub trait BaseReader {
    /// Fill `buf` with the base's bytes from `offset` on.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the base is unknown, too short or unreadable.
    fn read(&mut self, base_index: u64, offset: u64, buf: &mut [u8]) -> Result<(), CodecError>;

    /// As [`BaseReader::read`], with the map's hint for the first byte: the
    /// payload offset plus one of the block-frame block that holds
    /// `offset`, or 0 for none. A reader may ignore it.
    ///
    /// # Errors
    ///
    /// As [`BaseReader::read`].
    fn read_hinted(
        &mut self,
        base_index: u64,
        offset: u64,
        hint: u64,
        buf: &mut [u8],
    ) -> Result<(), CodecError> {
        let _ = hint;
        self.read(base_index, offset, buf)
    }
}

fn bad(why: &str) -> CodecError {
    CodecError::Malformed(format!("reference map: {why}"))
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// A byte source that counts what it gave.
struct Counted<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Counted<R> {
    fn byte(&mut self) -> Result<u8, CodecError> {
        let mut one = [0u8; 1];
        self.inner
            .read_exact(&mut one)
            .map_err(|_| bad("truncated"))?;
        self.read = self.read.saturating_add(1);
        Ok(one[0])
    }

    fn fill(&mut self, buf: &mut [u8]) -> Result<(), CodecError> {
        self.inner.read_exact(buf).map_err(|_| bad("truncated"))?;
        self.read = self.read.saturating_add(buf.len() as u64);
        Ok(())
    }

    /// The shortest LEB128 varint: no trailing zero group, at most 64 bits.
    fn varint(&mut self) -> Result<u64, CodecError> {
        let mut value: u64 = 0;
        for i in 0..10u32 {
            let b = self.byte()?;
            let group = u64::from(b & 0x7F);
            if i == 9 && b > 1 {
                return Err(bad("varint past 64 bits"));
            }
            value |= group << (7 * i);
            if b & 0x80 == 0 {
                if i > 0 && b == 0 {
                    return Err(bad("varint not in its shortest form"));
                }
                return Ok(value);
            }
        }
        Err(bad("varint too long"))
    }

    fn at_end(&mut self) -> Result<bool, CodecError> {
        let mut one = [0u8; 1];
        match self.inner.read(&mut one) {
            Ok(0) => Ok(true),
            Ok(_) => Ok(false),
            Err(_) => Err(bad("unreadable")),
        }
    }
}

/// Whether a literal may carry `codec`: an open codec that needs no base,
/// neither a frame nor a map.
#[must_use]
const fn literal_codec_allowed(codec: CodecId) -> bool {
    crate::is_open(codec)
        && !matches!(
            codec,
            BLOCK_FRAME
                | REFERENCE_MAP
                | crate::QRV
                | codecs::DERIVATION
                | codecs::VERSION_DELTA
                | codecs::SHARED_DICTIONARY
        )
}

/// The digests of the bases a map names, read from the head of its payload.
///
/// # Errors
///
/// [`CodecError::Malformed`] for a payload that does not start as a map, a
/// base count outside `1..=1024`, or a truncated list.
pub fn map_bases(head: &[u8]) -> Result<Vec<[u8; 32]>, CodecError> {
    let mut src = Counted {
        inner: head,
        read: 0,
    };
    read_bases(&mut src)
}

fn read_bases<R: Read>(src: &mut Counted<R>) -> Result<Vec<[u8; 32]>, CodecError> {
    if src.byte()? != REFERENCE_MAP as u8 {
        return Err(bad("tag"));
    }
    if src.byte()? != MAP_VERSION {
        return Err(bad("version"));
    }
    let count = src.varint()?;
    if count == 0 || count > MAX_MAP_BASES {
        return Err(bad("base count"));
    }
    let mut bases = Vec::with_capacity(usize::try_from(count).map_err(|_| bad("base count"))?);
    for _ in 0..count {
        let mut digest = [0u8; 32];
        src.fill(&mut digest)?;
        bases.push(digest);
    }
    Ok(bases)
}

/// What [`decode_map`] read.
///
/// Convenience: re-exported for the fuzz target `fuzz/fuzz_targets/bud_codec_map_decode.rs` and the readers of a map's header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSummary {
    /// The digests of the bases the map names.
    pub bases: Vec<[u8; 32]>,
    /// The entries it holds.
    pub entries: u64,
    /// The bytes copied from bases.
    pub copied: u64,
    /// The bytes carried as literals.
    pub literal: u64,
}

/// Decode a map from `payload` to exactly `content_len` bytes, reading the
/// copies from `bases` and writing the content to `out` as it is rebuilt.
///
/// # Errors
///
/// [`CodecError`] for a malformed map, entries whose lengths do not sum to
/// `content_len`, trailing bytes, a base read that fails or a write that
/// fails.
pub fn decode_map<R: Read, B: BaseReader, W: Write>(
    payload: R,
    content_len: u64,
    bases: &mut B,
    out: &mut W,
) -> Result<MapSummary, CodecError> {
    let mut src = Counted {
        inner: payload,
        read: 0,
    };
    let digests = read_bases(&mut src)?;
    let base_count = digests.len() as u64;
    let entries = src.varint()?;
    if entries == 0 {
        return Err(bad("no entry"));
    }
    let mut written: u64 = 0;
    let mut copied: u64 = 0;
    let mut literal: u64 = 0;
    let write = |out: &mut W, bytes: &[u8]| -> Result<(), CodecError> {
        out.write_all(bytes)
            .map_err(|e| CodecError::Malformed(format!("reference map: write: {e}")))
    };
    let mut chunk = vec![0u8; COPY_CHUNK];
    for _ in 0..entries {
        match src.byte()? {
            COPY_TAG => {
                let index = src.varint()?;
                let offset = src.varint()?;
                let len = src.varint()?;
                let hint = src.varint()?;
                if index >= base_count {
                    return Err(bad("base index"));
                }
                if len == 0 {
                    return Err(bad("empty entry"));
                }
                let end = written
                    .checked_add(len)
                    .filter(|end| *end <= content_len)
                    .ok_or(CodecError::TooLong { max: content_len })?;
                offset
                    .checked_add(len)
                    .ok_or_else(|| bad("copy past the base"))?;
                let mut done: u64 = 0;
                while done < len {
                    let step = usize::try_from((len - done).min(COPY_CHUNK as u64))
                        .map_err(|_| bad("copy"))?;
                    let piece = chunk.get_mut(..step).ok_or_else(|| bad("copy"))?;
                    if done == 0 {
                        bases.read_hinted(index, offset, hint, piece)?;
                    } else {
                        bases.read(index, offset + done, piece)?;
                    }
                    write(out, piece)?;
                    done += step as u64;
                }
                written = end;
                copied = copied.saturating_add(len);
            }
            LITERAL_TAG => {
                let len = src.varint()?;
                if len == 0 || len > MAX_BLOCK_BYTES {
                    return Err(bad("literal length"));
                }
                let mut codec_bytes = [0u8; 2];
                src.fill(&mut codec_bytes)?;
                let codec = CodecId::from_le_bytes(codec_bytes);
                if !literal_codec_allowed(codec) {
                    return Err(bad("literal codec"));
                }
                let coded_len = src.varint()?;
                if coded_len > MAX_LITERAL_CODED {
                    return Err(bad("literal too long"));
                }
                let end = written
                    .checked_add(len)
                    .filter(|end| *end <= content_len)
                    .ok_or(CodecError::TooLong { max: content_len })?;
                let mut coded = vec![0u8; usize::try_from(coded_len).map_err(|_| bad("literal"))?];
                src.fill(&mut coded)?;
                let block = crate::decode_stream(codec, &coded, len)?;
                write(out, &block)?;
                written = end;
                literal = literal.saturating_add(len);
            }
            _ => return Err(bad("entry tag")),
        }
    }
    if written != content_len {
        return Err(CodecError::TooShort {
            want: content_len,
            got: written,
        });
    }
    if !src.at_end()? {
        return Err(bad("trailing bytes"));
    }
    Ok(MapSummary {
        bases: digests,
        entries,
        copied,
        literal,
    })
}

/// One entry of a map as [`walk_map`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapEntry {
    /// `len` bytes of base `base_index` from `offset`.
    Copy {
        /// The base's place in the map's base list.
        base_index: u64,
        /// Where the copy starts in the base's content.
        offset: u64,
        /// Bytes copied.
        len: u64,
        /// The reader's hint for the first byte.
        hint: u64,
    },
    /// `len` bytes carried in the map, coded with `codec` in `coded_len`.
    Literal {
        /// Content bytes the literal decodes to.
        len: u64,
        /// The literal's codec.
        codec: CodecId,
        /// Where its coded bytes start in the payload.
        at: u64,
        /// Its coded bytes.
        coded_len: u64,
    },
}

/// Read a map's bases and hand each entry to `visit` in order, without any
/// base and without decoding a literal: what a reader shows a person.
///
/// # Errors
///
/// [`CodecError`] for a malformed map or trailing bytes.
pub fn walk_map<R: Read, F: FnMut(&MapEntry)>(
    payload: R,
    mut visit: F,
) -> Result<Vec<[u8; 32]>, CodecError> {
    let mut src = Counted {
        inner: payload,
        read: 0,
    };
    let digests = read_bases(&mut src)?;
    let base_count = digests.len() as u64;
    let entries = src.varint()?;
    if entries == 0 {
        return Err(bad("no entry"));
    }
    let mut skip = vec![0u8; COPY_CHUNK];
    for _ in 0..entries {
        match src.byte()? {
            COPY_TAG => {
                let base_index = src.varint()?;
                let offset = src.varint()?;
                let len = src.varint()?;
                let hint = src.varint()?;
                if base_index >= base_count || len == 0 {
                    return Err(bad("copy entry"));
                }
                visit(&MapEntry::Copy {
                    base_index,
                    offset,
                    len,
                    hint,
                });
            }
            LITERAL_TAG => {
                let len = src.varint()?;
                let mut codec_bytes = [0u8; 2];
                src.fill(&mut codec_bytes)?;
                let codec = CodecId::from_le_bytes(codec_bytes);
                let coded_len = src.varint()?;
                if len == 0 || len > MAX_BLOCK_BYTES || coded_len > MAX_LITERAL_CODED {
                    return Err(bad("literal entry"));
                }
                let at = src.read;
                let mut left = coded_len;
                while left > 0 {
                    let step =
                        usize::try_from(left.min(COPY_CHUNK as u64)).map_err(|_| bad("literal"))?;
                    src.fill(skip.get_mut(..step).ok_or_else(|| bad("literal"))?)?;
                    left -= step as u64;
                }
                visit(&MapEntry::Literal {
                    len,
                    codec,
                    at,
                    coded_len,
                });
            }
            _ => return Err(bad("entry tag")),
        }
    }
    if !src.at_end()? {
        return Err(bad("trailing bytes"));
    }
    Ok(digests)
}

/// The content length a map describes: the sum of its entries' lengths,
/// read without any base and without decoding a literal. A sealed map
/// carries no length outside its plaintext; this is how a reader learns it.
///
/// # Errors
///
/// [`CodecError`] for a malformed map, a length that overflows or trailing
/// bytes.
pub fn map_content_len<R: Read>(payload: R) -> Result<u64, CodecError> {
    let mut src = Counted {
        inner: payload,
        read: 0,
    };
    let base_count = read_bases(&mut src)?.len() as u64;
    let entries = src.varint()?;
    if entries == 0 {
        return Err(bad("no entry"));
    }
    let mut total: u64 = 0;
    let mut skip = vec![0u8; COPY_CHUNK];
    for _ in 0..entries {
        let len = match src.byte()? {
            COPY_TAG => {
                let index = src.varint()?;
                let offset = src.varint()?;
                let len = src.varint()?;
                let _hint = src.varint()?;
                if index >= base_count || len == 0 || offset.checked_add(len).is_none() {
                    return Err(bad("copy"));
                }
                len
            }
            LITERAL_TAG => {
                let len = src.varint()?;
                if len == 0 || len > MAX_BLOCK_BYTES {
                    return Err(bad("literal length"));
                }
                let mut codec_bytes = [0u8; 2];
                src.fill(&mut codec_bytes)?;
                if !literal_codec_allowed(CodecId::from_le_bytes(codec_bytes)) {
                    return Err(bad("literal codec"));
                }
                let mut coded = src.varint()?;
                if coded > MAX_LITERAL_CODED {
                    return Err(bad("literal too long"));
                }
                while coded > 0 {
                    let step = usize::try_from(coded.min(COPY_CHUNK as u64))
                        .map_err(|_| bad("literal"))?;
                    src.fill(skip.get_mut(..step).ok_or_else(|| bad("literal"))?)?;
                    coded -= step as u64;
                }
                len
            }
            _ => return Err(bad("entry tag")),
        };
        total = total.checked_add(len).ok_or_else(|| bad("length"))?;
    }
    if !src.at_end()? {
        return Err(bad("trailing bytes"));
    }
    Ok(total)
}

/// Decode a map held in memory against bases held in memory, to exactly
/// `content_len` bytes. The bases are in the map's order.
///
/// # Errors
///
/// As [`decode_map`], and a base that is not as long as a copy needs.
///
/// Convenience: public for the fuzz target `fuzz/fuzz_targets/bud_codec_map_decode.rs`.
pub fn decode_map_in_memory(
    payload: &[u8],
    bases: &[&[u8]],
    content_len: u64,
) -> Result<Vec<u8>, CodecError> {
    struct Slices<'a>(&'a [&'a [u8]]);
    impl BaseReader for Slices<'_> {
        fn read(&mut self, index: u64, offset: u64, buf: &mut [u8]) -> Result<(), CodecError> {
            let base = usize::try_from(index)
                .ok()
                .and_then(|i| self.0.get(i))
                .ok_or_else(|| bad("unknown base"))?;
            let start = usize::try_from(offset).map_err(|_| bad("copy past the base"))?;
            let bytes = start
                .checked_add(buf.len())
                .and_then(|end| base.get(start..end))
                .ok_or_else(|| bad("copy past the base"))?;
            buf.copy_from_slice(bytes);
            Ok(())
        }
    }
    let cap = usize::try_from(content_len.min(1 << 24)).unwrap_or(0);
    let mut out = Vec::with_capacity(cap);
    decode_map(payload, content_len, &mut Slices(bases), &mut out)?;
    Ok(out)
}

/// Builds a map: the base digests first, then the entries in content
/// order, then [`MapWriter::finish`].
#[derive(Debug, Clone)]
pub struct MapWriter {
    bases: u64,
    head: Vec<u8>,
    entries: Vec<u8>,
    count: u64,
    content_len: u64,
}

impl MapWriter {
    /// A map over `bases`, the content id digests of its bases in the
    /// order the copies name them.
    ///
    /// # Errors
    ///
    /// [`CodecError::Encode`] for no base or more than 1 024.
    pub fn new(bases: &[[u8; 32]]) -> Result<Self, CodecError> {
        let count = bases.len() as u64;
        if count == 0 || count > MAX_MAP_BASES {
            return Err(CodecError::Encode(String::from(
                "a map names 1 to 1024 bases",
            )));
        }
        let mut head = vec![REFERENCE_MAP as u8, MAP_VERSION];
        put_varint(&mut head, count);
        for digest in bases {
            head.extend_from_slice(digest);
        }
        Ok(Self {
            bases: count,
            head,
            entries: Vec::new(),
            count: 0,
            content_len: 0,
        })
    }

    /// Append a copy of `len` bytes of base `base_index` from `offset`;
    /// `hint` is 0 or the payload offset plus one of the base's block that
    /// holds `offset`.
    ///
    /// # Errors
    ///
    /// [`CodecError::Encode`] for an unknown base, an empty copy or a
    /// length that overflows.
    pub fn copy(
        &mut self,
        base_index: u64,
        offset: u64,
        len: u64,
        hint: u64,
    ) -> Result<(), CodecError> {
        if base_index >= self.bases || len == 0 || offset.checked_add(len).is_none() {
            return Err(CodecError::Encode(String::from("map copy")));
        }
        self.grow(len)?;
        self.entries.push(COPY_TAG);
        put_varint(&mut self.entries, base_index);
        put_varint(&mut self.entries, offset);
        put_varint(&mut self.entries, len);
        put_varint(&mut self.entries, hint);
        Ok(())
    }

    /// Append `content` as literal blocks, each coded with the shortest
    /// verified codec a literal may carry.
    ///
    /// # Errors
    ///
    /// [`CodecError::Encode`] for empty content or a length that overflows.
    pub fn literal(&mut self, content: &[u8]) -> Result<(), CodecError> {
        if content.is_empty() {
            return Err(CodecError::Encode(String::from("empty literal")));
        }
        let block = usize::try_from(MAX_BLOCK_BYTES).unwrap_or(usize::MAX);
        for piece in content.chunks(block) {
            let selected = crate::select_block(piece);
            let (codec, coded) = if literal_codec_allowed(selected.codec) {
                (selected.codec, selected.payload)
            } else {
                (crate::RAW, piece.to_vec())
            };
            self.literal_coded(codec, &coded, piece.len() as u64)?;
        }
        Ok(())
    }

    /// Append one literal block already coded with `codec`.
    ///
    /// # Errors
    ///
    /// [`CodecError::Encode`] for a codec a literal may not carry, a length
    /// outside `1..=8 MiB` or coded bytes that do not decode to it.
    fn literal_coded(&mut self, codec: CodecId, coded: &[u8], len: u64) -> Result<(), CodecError> {
        if !literal_codec_allowed(codec)
            || len == 0
            || len > MAX_BLOCK_BYTES
            || coded.len() as u64 > MAX_LITERAL_CODED
        {
            return Err(CodecError::Encode(String::from("map literal")));
        }
        crate::decode_stream(codec, coded, len)?;
        self.grow(len)?;
        self.entries.push(LITERAL_TAG);
        put_varint(&mut self.entries, len);
        self.entries.extend_from_slice(&codec.to_le_bytes());
        put_varint(&mut self.entries, coded.len() as u64);
        self.entries.extend_from_slice(coded);
        Ok(())
    }

    fn grow(&mut self, len: u64) -> Result<(), CodecError> {
        self.content_len = self
            .content_len
            .checked_add(len)
            .ok_or_else(|| CodecError::Encode(String::from("map length")))?;
        self.count += 1;
        Ok(())
    }

    /// The content length the entries so far describe.
    #[must_use]
    pub const fn content_len(&self) -> u64 {
        self.content_len
    }

    /// The payload and the content length it decodes to.
    ///
    /// # Errors
    ///
    /// [`CodecError::Encode`] for a map with no entry.
    pub fn finish(self) -> Result<(Vec<u8>, u64), CodecError> {
        if self.count == 0 {
            return Err(CodecError::Encode(String::from("a map with no entry")));
        }
        let mut payload = self.head;
        put_varint(&mut payload, self.count);
        payload.extend_from_slice(&self.entries);
        Ok((payload, self.content_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn a_map_of_copies_and_literals_round_trips() {
        let first: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let second = b"the second base, a short one".to_vec();
        let mut w = MapWriter::new(&[[1; 32], [2; 32]]).unwrap();
        w.copy(0, 1_000, 150_000, 0).unwrap();
        w.literal(b"a literal between two copies").unwrap();
        w.copy(1, 4, 6, 0).unwrap();
        w.literal(&vec![b'z'; 100_000]).unwrap();
        let (payload, len) = w.finish().unwrap();
        let mut expected = first[1_000..151_000].to_vec();
        expected.extend_from_slice(b"a literal between two copies");
        expected.extend_from_slice(&second[4..10]);
        expected.extend_from_slice(&vec![b'z'; 100_000]);
        assert_eq!(len, expected.len() as u64);
        let got = decode_map_in_memory(&payload, &[&first, &second], len).unwrap();
        assert_eq!(got, expected);
        assert_eq!(map_bases(&payload).unwrap(), vec![[1; 32], [2; 32]]);
        assert!(payload.len() < 2_000, "the copies cost no content bytes");
        // Without a base the generic decoder refuses by name.
        assert_eq!(
            crate::decode(REFERENCE_MAP, &payload, len),
            Err(CodecError::NeedsBase(REFERENCE_MAP))
        );
    }

    #[test]
    fn a_map_walks_its_entries_without_its_bases() {
        let mut w = MapWriter::new(&[[1; 32], [2; 32]]).unwrap();
        w.copy(1, 7, 300, 0).unwrap();
        w.literal(b"between").unwrap();
        w.copy(0, 0, 5, 0).unwrap();
        let (payload, _) = w.finish().unwrap();
        let mut seen = Vec::new();
        let bases = walk_map(payload.as_slice(), |e| seen.push(*e)).unwrap();
        assert_eq!(bases, vec![[1; 32], [2; 32]]);
        assert_eq!(seen.len(), 3);
        assert!(matches!(
            seen[0],
            MapEntry::Copy {
                base_index: 1,
                offset: 7,
                len: 300,
                ..
            }
        ));
        assert!(matches!(seen[1], MapEntry::Literal { len: 7, .. }));
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(walk_map(trailing.as_slice(), |_| {}).is_err());
    }

    /// A base reader over a content no memory holds: byte `i` is a function
    /// of `i`.
    struct Virtual;
    impl BaseReader for Virtual {
        fn read(&mut self, _: u64, offset: u64, buf: &mut [u8]) -> Result<(), CodecError> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((offset + i as u64) % 253) as u8;
            }
            Ok(())
        }
    }

    /// A writer that keeps only a digest and the count.
    struct Hashing(Sha256, u64);
    impl Write for Hashing {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.update(buf);
            self.1 += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_map_streams_a_content_larger_than_memory() {
        const GIB: u64 = 1 << 30;
        let mut w = MapWriter::new(&[[9; 32]]).unwrap();
        // 64 GiB from one virtual base, in eight copies, and one literal.
        for i in 0..8 {
            w.copy(0, i * 8 * GIB, 8 * GIB, 0).unwrap();
        }
        w.literal(b"tail").unwrap();
        let (payload, len) = w.finish().unwrap();
        assert_eq!(len, 64 * GIB + 4);
        // Only the size is checked here: hashing 64 GiB is the work of a
        // run, not of a unit test. The reader pulls a prefix and stops.
        struct Prefix(u64);
        impl Write for Prefix {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                // A write past the prefix is refused before it is counted.
                if self.0 + buf.len() as u64 > 3 * COPY_CHUNK as u64 {
                    return Err(std::io::Error::other("enough"));
                }
                self.0 += buf.len() as u64;
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut sink = Prefix(0);
        let stopped = decode_map(payload.as_slice(), len, &mut Virtual, &mut sink);
        assert!(stopped.is_err());
        assert_eq!(sink.0, 3 * COPY_CHUNK as u64);
        // A 256 MiB map streams through in 64 KiB pieces to the end.
        let mut w = MapWriter::new(&[[9; 32]]).unwrap();
        w.copy(0, 5, 256 << 20, 0).unwrap();
        let (payload, len) = w.finish().unwrap();
        let mut hashing = Hashing(Sha256::new(), 0);
        let summary = decode_map(payload.as_slice(), len, &mut Virtual, &mut hashing).unwrap();
        assert_eq!(hashing.1, 256 << 20);
        assert_eq!(summary.copied, 256 << 20);
    }

    #[test]
    fn a_wrong_hint_never_yields_accepted_content() {
        /// Reads the base at the hint when there is one, as a fast reader
        /// would: a lying hint moves the read.
        struct Hinted<'a>(&'a [u8]);
        impl BaseReader for Hinted<'_> {
            fn read(&mut self, _: u64, offset: u64, buf: &mut [u8]) -> Result<(), CodecError> {
                let start = offset as usize;
                buf.copy_from_slice(&self.0[start..start + buf.len()]);
                Ok(())
            }
            fn read_hinted(
                &mut self,
                index: u64,
                offset: u64,
                hint: u64,
                buf: &mut [u8],
            ) -> Result<(), CodecError> {
                let at = if hint == 0 { offset } else { hint - 1 };
                self.read(index, at, buf)
            }
        }
        let base: Vec<u8> = (0..4_096u32).map(|i| (i % 241) as u8).collect();
        let truth = base[100..1_100].to_vec();
        let digest = Sha256::digest(&truth);
        let mut honest = MapWriter::new(&[[3; 32]]).unwrap();
        honest.copy(0, 100, 1_000, 0).unwrap();
        let (payload, len) = honest.finish().unwrap();
        let mut out = Vec::new();
        decode_map(payload.as_slice(), len, &mut Hinted(&base), &mut out).unwrap();
        assert_eq!(Sha256::digest(&out), digest);
        let mut lying = MapWriter::new(&[[3; 32]]).unwrap();
        lying.copy(0, 100, 1_000, 2_001).unwrap();
        let (payload, len) = lying.finish().unwrap();
        let mut out = Vec::new();
        decode_map(payload.as_slice(), len, &mut Hinted(&base), &mut out).unwrap();
        assert_ne!(
            Sha256::digest(&out),
            digest,
            "the content id check refuses it"
        );
        // A reader that ignores the hint is right whatever it says.
        let got = decode_map_in_memory(&payload, &[&base], len).unwrap();
        assert_eq!(Sha256::digest(&got), digest);
    }

    #[test]
    fn a_map_tells_its_content_length_without_its_bases() {
        let mut writer = MapWriter::new(&[[1; 32], [2; 32]]).unwrap();
        writer.copy(1, 5, 300, 0).unwrap();
        writer.literal(b"literal bytes").unwrap();
        writer.copy(0, 0, 7, 0).unwrap();
        let (map, len) = writer.finish().unwrap();
        assert_eq!(map_content_len(map.as_slice()).unwrap(), len);
        assert_eq!(len, 300 + 13 + 7);
        let mut trailing = map.clone();
        trailing.push(0);
        assert!(map_content_len(trailing.as_slice()).is_err());
        assert!(map_content_len(&map[..map.len() - 1]).is_err());
    }

    #[test]
    fn a_map_with_trailing_bytes_or_a_long_varint_is_refused() {
        let base = vec![7u8; 64];
        let mut w = MapWriter::new(&[[4; 32]]).unwrap();
        w.copy(0, 0, 10, 0).unwrap();
        let (payload, len) = w.finish().unwrap();
        assert!(decode_map_in_memory(&payload, &[&base], len).is_ok());
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(decode_map_in_memory(&trailing, &[&base], len).is_err());
        // The base count 1 written in two bytes (0x81 0x00).
        let mut long = vec![REFERENCE_MAP as u8, MAP_VERSION, 0x81, 0x00];
        long.extend_from_slice(&payload[3..]);
        assert!(decode_map_in_memory(&long, &[&base], len).is_err());
        // Wrong total, empty copy, unknown tag, unknown base, base codecs.
        assert!(decode_map_in_memory(&payload, &[&base], len + 1).is_err());
        assert!(decode_map_in_memory(&payload, &[&base], len - 1).is_err());
        let mut head = vec![REFERENCE_MAP as u8, MAP_VERSION, 1];
        head.extend_from_slice(&[4; 32]);
        let entry = |bytes: &[u8]| {
            let mut p = head.clone();
            p.push(1);
            p.extend_from_slice(bytes);
            p
        };
        assert!(decode_map_in_memory(&entry(&[0, 0, 0, 0, 0]), &[&base], 0).is_err());
        assert!(decode_map_in_memory(&entry(&[2, 0, 0, 1, 0]), &[&base], 1).is_err());
        assert!(decode_map_in_memory(&entry(&[0, 1, 0, 1, 0]), &[&base], 1).is_err());
        for codec in [10u16, 11, 12, 27, 28] {
            let mut lit = vec![1, 1];
            lit.extend_from_slice(&codec.to_le_bytes());
            lit.extend_from_slice(&[1, b'x']);
            assert!(
                decode_map_in_memory(&entry(&lit), &[&base], 1).is_err(),
                "codec {codec} inside a map"
            );
        }
        assert!(map_bases(&[REFERENCE_MAP as u8, MAP_VERSION, 0]).is_err());
        assert!(MapWriter::new(&[]).is_err());
        assert!(MapWriter::new(&vec![[0; 32]; 1_025]).is_err());
    }

    /// The golden vector: these bytes decode, against the base
    /// `b"0123456789abcdef"`, to the content `b"89abc" + b"XYZ" + b"0123"`.
    #[test]
    fn the_golden_map_decodes_to_its_digest() {
        let mut payload = vec![0x1C, 0x01, 0x01];
        payload.extend_from_slice(&[0xAB; 32]);
        payload.extend_from_slice(&[
            0x03, // three entries
            0x00, 0x00, 0x08, 0x05, 0x00, // copy base 0 from 8, 5 bytes
            0x01, 0x03, 0x00, 0x00, 0x03, b'X', b'Y', b'Z', // raw literal
            0x00, 0x00, 0x00, 0x04, 0x00, // copy base 0 from 0, 4 bytes
        ]);
        let base = b"0123456789abcdef";
        let out = decode_map_in_memory(&payload, &[base], 12).unwrap();
        assert_eq!(out, b"89abcXYZ0123");
        assert_eq!(
            hex(&Sha256::digest(&out)),
            "036ca5a191974031afeb832f47651bd1f0e56f2a37611e3ecb8931c2217cc392"
        );
        let mut w = MapWriter::new(&[[0xAB; 32]]).unwrap();
        w.copy(0, 8, 5, 0).unwrap();
        w.literal_coded(crate::RAW, b"XYZ", 3).unwrap();
        w.copy(0, 0, 4, 0).unwrap();
        assert_eq!(w.finish().unwrap(), (payload, 12));
    }
}
