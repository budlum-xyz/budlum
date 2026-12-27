//! BOF-1, the B.U.D. object format.
//!
//! The object carries only what cannot be derived. Segment count, frame
//! count and the video commitment follow from the object length and the
//! profile, so they are not written. Repair symbols are not written either:
//! they are regenerated from the source symbols.
//!
//! Canonical binary layout (integers are bounded LEB128):
//!
//! | Field | Type | Present | Notes |
//! |---|---|---|---|
//! | `magic` | `[2]` | always | `BD` |
//! | `version` | `u8` | always | `1` |
//! | `flags` | `u8` | always | bit0 sealed, bit1 live segment, bit2 has base, bit3 has context; other bits 0 |
//! | `profile` | varint (2) | always | registered profile id, P0 = 0 |
//! | `codec` | varint (2) | always | A0 codec id |
//! | `dictionary` | varint (4) | always | 0 = none |
//! | `base` | `[32]` | bit2 | content id digest of the base object |
//! | `content_len` | varint (9) | always | 0 in a sealed object |
//! | `content_digest` | `[32]` | always | SHA-256 (public) or HMAC-SHA-256 (sealed) |
//! | `payload_len` | varint (9) | always | |
//! | `prev_object` | `[32]` | bit1 | commitment of the previous live segment |
//! | `context_manifest` | `[32]` | bit3 | refused: a shared dictionary travels as a base (codec 12) |
//! | `payload` | bytes | always | `payload_len` bytes, nothing after |
//!
//! The parser never panics, never allocates from an untrusted length before
//! it has checked the bytes are there, and charges a [`Meter`] for the copy.

#[cfg(test)]
use super::content_id::PublicHasher;
use super::content_id::{ContentId, ContentIdKind};
use super::limits::{Profile, ProfileId};
use super::meter::{Meter, MeterError};
use super::varint::{self, VarintError};

/// `BD`: the two bytes every object begins with.
pub const MAGIC: [u8; 2] = *b"BD";
/// The only version.
pub const VERSION: u8 = 1;

const MAX_PROFILE_BYTES: usize = 2;
const MAX_CODEC_BYTES: usize = 2;
const MAX_DICTIONARY_BYTES: usize = 4;
const MAX_LEN_BYTES: usize = 9;

/// A0 codec id.
pub type CodecId = u16;

/// The raw codec: the payload is the content.
pub const CODEC_RAW: CodecId = 0;

/// The registered codec ids. Id 9 is reserved and never valid.
#[must_use]
pub const fn codec_is_registered(id: CodecId) -> bool {
    bud_codec::registry::is_registered(id)
}

/// Whether new public-testnet objects may select this codec at launch.
#[must_use]
pub const fn codec_is_open_on_testnet(id: CodecId) -> bool {
    bud_codec::is_open_on_testnet(id)
}

/// The header flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags(u8);

impl Flags {
    /// The payload is encrypted and the content id is keyed.
    pub const SEALED: u8 = 1 << 0;
    /// The object is one segment of a live stream.
    pub const LIVE: u8 = 1 << 1;
    /// The object depends on a base object (delta or derivation).
    pub const HAS_BASE: u8 = 1 << 2;
    /// The object depends on a shared compression context.
    pub const HAS_CONTEXT: u8 = 1 << 3;
    /// The sealed frame is not padded: the object's length is its
    /// ciphertext's, and so tells the content's.
    pub const UNPADDED: u8 = 1 << 4;
    const KNOWN: u8 =
        Self::SEALED | Self::LIVE | Self::HAS_BASE | Self::HAS_CONTEXT | Self::UNPADDED;

    /// Flags from their byte. Unknown bits are refused.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::UnknownFlags`].
    pub const fn from_byte(b: u8) -> Result<Self, Bof1Error> {
        if b & !Self::KNOWN != 0 {
            return Err(Bof1Error::UnknownFlags(b));
        }
        // Only a sealed frame is ever padded: the bit says nothing on
        // public content, and one content has one header.
        if b & Self::UNPADDED != 0 && b & Self::SEALED == 0 {
            return Err(Bof1Error::UnknownFlags(b));
        }
        Ok(Self(b))
    }

    /// The byte.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether `bit` is set.
    #[must_use]
    pub const fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
}

/// Why an object was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bof1Error {
    /// Not `BD`.
    BadMagic,
    /// Not version 1.
    BadVersion(u8),
    /// A flag bit outside the defined ones, or one that needs `SEALED` without it.
    UnknownFlags(u8),
    /// The profile id is not registered.
    UnknownProfile(u64),
    /// The codec id is not registered.
    UnknownCodec(u64),
    /// The dictionary index is not registered.
    UnknownDictionary(u64),
    /// The context manifest bit is set; no context is registered yet.
    ContextNotOpen,
    /// A sealed object wrote a non-zero `content_len`.
    SealedContentLen,
    /// The input ended inside a field.
    Truncated(&'static str),
    /// A varint field is malformed.
    Varint(&'static str, VarintError),
    /// Bytes after the payload.
    TrailingBytes(u64),
    /// The meter refused the payload copy.
    Budget(MeterError),
    /// The content does not match the header (digest, length or codec).
    ContentMismatch,
    /// Canonical BOF-1 text representation is malformed.
    TextFormat(&'static str),
    /// Decoded BOF-1 text failed the trailing object commitment check.
    CommitmentMismatch,
    /// A header flag and its field disagree; nothing was encoded.
    Inconsistent(&'static str),
    /// A reference map (codec 28) is rebuilt from its bases:
    /// `Object::map_content`.
    NeedsBases,
    /// A QR video (codec 29) is played by the machine, which is a program of
    /// its own: `crate::film_process::Machine`.
    NeedsMachine,
}

impl From<MeterError> for Bof1Error {
    fn from(e: MeterError) -> Self {
        Self::Budget(e)
    }
}

/// The registered dictionary indices. Only 0 (no dictionary) until the
/// dictionary registry opens.
#[must_use]
const fn dictionary_is_registered(index: u32) -> bool {
    index == 0
}

/// The BOF-1 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Flags.
    pub flags: Flags,
    /// Profile id.
    pub profile: ProfileId,
    /// A0 codec id.
    pub codec: CodecId,
    /// Dictionary index; 0 = none.
    pub dictionary: u32,
    /// Base object digest, present with [`Flags::HAS_BASE`].
    pub base: Option<[u8; 32]>,
    /// Content length; 0 in a sealed object.
    pub content_len: u64,
    /// Content digest.
    pub content_digest: [u8; 32],
    /// Payload length.
    pub payload_len: u64,
    /// Previous live segment commitment, present with [`Flags::LIVE`].
    pub prev_object: Option<[u8; 32]>,
    /// Context manifest id, present with [`Flags::HAS_CONTEXT`].
    pub context_manifest: Option<[u8; 32]>,
}

impl Header {
    /// The header's canonical bytes: everything an object's encoding
    /// carries before its payload. A streaming writer emits these, then
    /// `payload_len` bytes of payload.
    #[must_use]
    pub fn encode_prefix(&self) -> Vec<u8> {
        let h = self;
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(h.flags.bits());
        varint::write(&mut out, u64::from(h.profile));
        varint::write(&mut out, u64::from(h.codec));
        varint::write(&mut out, u64::from(h.dictionary));
        if let Some(base) = h.base {
            out.extend_from_slice(&base);
        }
        varint::write(&mut out, h.content_len);
        out.extend_from_slice(&h.content_digest);
        varint::write(&mut out, h.payload_len);
        if let Some(prev) = h.prev_object {
            out.extend_from_slice(&prev);
        }
        if let Some(context) = h.context_manifest {
            out.extend_from_slice(&context);
        }
        out
    }

    /// Parse the header at the start of `input`: the header and how many
    /// bytes it took. The payload is not read, so a streaming reader parses
    /// the header from the first segment alone.
    ///
    /// # Errors
    ///
    /// As [`Object::decode`] for the header's fields.
    pub fn decode_prefix(input: &[u8]) -> Result<(Self, usize), Bof1Error> {
        let mut r = Reader::new(input);
        if r.take(2, "magic")? != MAGIC {
            return Err(Bof1Error::BadMagic);
        }
        let version = r.byte("version")?;
        if version != VERSION {
            return Err(Bof1Error::BadVersion(version));
        }
        let flags = Flags::from_byte(r.byte("flags")?)?;
        let profile_raw = r.varint(MAX_PROFILE_BYTES, "profile")?;
        let profile = ProfileId::try_from(profile_raw)
            .ok()
            .filter(|p| Profile::by_id(*p).is_some())
            .ok_or(Bof1Error::UnknownProfile(profile_raw))?;
        let codec_raw = r.varint(MAX_CODEC_BYTES, "codec")?;
        let codec = CodecId::try_from(codec_raw)
            .ok()
            .filter(|c| codec_is_registered(*c))
            .ok_or(Bof1Error::UnknownCodec(codec_raw))?;
        let dict_raw = r.varint(MAX_DICTIONARY_BYTES, "dictionary")?;
        let dictionary = u32::try_from(dict_raw)
            .ok()
            .filter(|d| dictionary_is_registered(*d))
            .ok_or(Bof1Error::UnknownDictionary(dict_raw))?;
        if codec == bud_codec::codecs::SHARED_DICTIONARY
            && (flags.has(Flags::SEALED) || !flags.has(Flags::HAS_BASE))
        {
            return Err(Bof1Error::Inconsistent("codec 12 needs a public base"));
        }
        let base = if flags.has(Flags::HAS_BASE) {
            Some(r.array32("base")?)
        } else {
            None
        };
        let content_len = r.varint(MAX_LEN_BYTES, "content_len")?;
        if flags.has(Flags::SEALED) && content_len != 0 {
            return Err(Bof1Error::SealedContentLen);
        }
        let content_digest = r.array32("content_digest")?;
        let payload_len = r.varint(MAX_LEN_BYTES, "payload_len")?;
        let prev_object = if flags.has(Flags::LIVE) {
            Some(r.array32("prev_object")?)
        } else {
            None
        };
        let context_manifest = if flags.has(Flags::HAS_CONTEXT) {
            Some(r.array32("context_manifest")?)
        } else {
            None
        };
        let used = input.len() - r.rest().len();
        Ok((
            Self {
                flags,
                profile,
                codec,
                dictionary,
                base,
                content_len,
                content_digest,
                payload_len,
                prev_object,
                context_manifest,
            },
            used,
        ))
    }
    /// The profile this header names.
    #[must_use]
    pub const fn profile(&self) -> Option<Profile> {
        Profile::by_id(self.profile)
    }

    /// Whether the object is sealed.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        self.flags.has(Flags::SEALED)
    }
}

/// A BOF-1 object: header and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The header.
    pub header: Header,
    /// The payload bytes.
    pub payload: Vec<u8>,
}

struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn rest(&self) -> &'a [u8] {
        self.input.get(self.pos..).unwrap_or(&[])
    }

    fn take(&mut self, n: usize, field: &'static str) -> Result<&'a [u8], Bof1Error> {
        let end = self.pos.checked_add(n).ok_or(Bof1Error::Truncated(field))?;
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or(Bof1Error::Truncated(field))?;
        self.pos = end;
        Ok(bytes)
    }

    fn byte(&mut self, field: &'static str) -> Result<u8, Bof1Error> {
        self.take(1, field)?
            .first()
            .copied()
            .ok_or(Bof1Error::Truncated(field))
    }

    fn array32(&mut self, field: &'static str) -> Result<[u8; 32], Bof1Error> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32, field)?);
        Ok(out)
    }

    fn varint(&mut self, max: usize, field: &'static str) -> Result<u64, Bof1Error> {
        let (v, used) = varint::read(self.rest(), max).map_err(|e| Bof1Error::Varint(field, e))?;
        self.pos = self.pos.saturating_add(used);
        Ok(v)
    }
}

impl Object {
    /// A public object with the raw codec, for the tests.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn raw_public(content: &[u8]) -> Self {
        Self::raw(content)
    }

    /// A public object with the raw codec: the payload is the content.
    pub(super) fn raw(content: &[u8]) -> Self {
        let id = ContentId::public(content);
        Self {
            header: Header {
                flags: Flags::default(),
                profile: Profile::P0.id,
                codec: CODEC_RAW,
                dictionary: 0,
                base: None,
                content_len: id.len,
                content_digest: id.digest,
                payload_len: content.len() as u64,
                prev_object: None,
                context_manifest: None,
            },
            payload: content.to_vec(),
        }
    }

    /// A public object whose payload is `payload`, coded with `codec`. The
    /// payload must decode to exactly `content` under the codec: an object
    /// never carries a payload that produces different content.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::ContentMismatch`] when the payload does not decode to the
    /// content under the codec.
    pub fn public_coded(
        codec: CodecId,
        payload: Vec<u8>,
        content: &[u8],
    ) -> Result<Self, Bof1Error> {
        let id = ContentId::public(content);
        if codec == CODEC_RAW {
            if payload != content {
                return Err(Bof1Error::ContentMismatch);
            }
            return Ok(Self::raw(content));
        }
        let decoded =
            bud_codec::decode(codec, &payload, id.len).map_err(|_| Bof1Error::ContentMismatch)?;
        if decoded != content {
            return Err(Bof1Error::ContentMismatch);
        }
        Ok(Self {
            header: Header {
                flags: Flags::default(),
                profile: Profile::P0.id,
                codec,
                dictionary: 0,
                base: None,
                content_len: id.len,
                content_digest: id.digest,
                payload_len: payload.len() as u64,
                prev_object: None,
                context_manifest: None,
            },
            payload,
        })
    }

    /// A public derivative: `payload` is a base codec's (10 or 11) delta of
    /// `content` against `base`, and the header names the base by its
    /// content digest. The payload must decode to exactly `content` against
    /// the base.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::ContentMismatch`] when the payload does not rebuild the
    /// content against the base.
    pub fn public_derived(
        codec: CodecId,
        payload: Vec<u8>,
        content: &[u8],
        base: &[u8],
    ) -> Result<Self, Bof1Error> {
        let id = ContentId::public(content);
        let decoded = bud_codec::decode_with_base(codec, &payload, base, id.len)
            .map_err(|_| Bof1Error::ContentMismatch)?;
        if decoded != content {
            return Err(Bof1Error::ContentMismatch);
        }
        Ok(Self {
            header: Header {
                flags: Flags(Flags::HAS_BASE),
                profile: Profile::P0.id,
                codec,
                dictionary: 0,
                base: Some(ContentId::public(base).digest),
                content_len: id.len,
                content_digest: id.digest,
                payload_len: payload.len() as u64,
                prev_object: None,
                context_manifest: None,
            },
            payload,
        })
    }

    /// A public reference map (codec 28) for content `id`. The map names
    /// its bases itself; the header carries no base. Whether the map
    /// rebuilds `id` is checked when it is read
    /// (`Object::map_content`), against bases the writer may not hold.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::ContentMismatch`] for a sealed id or a payload that is
    /// not a map.
    pub fn public_map(payload: Vec<u8>, id: ContentId) -> Result<Self, Bof1Error> {
        if id.kind != ContentIdKind::Public || bud_codec::map_bases(&payload).is_err() {
            return Err(Bof1Error::ContentMismatch);
        }
        Ok(Self {
            header: Header {
                flags: Flags::default(),
                profile: Profile::P0.id,
                codec: bud_codec::REFERENCE_MAP,
                dictionary: 0,
                base: None,
                content_len: id.len,
                content_digest: id.digest,
                payload_len: payload.len() as u64,
                prev_object: None,
                context_manifest: None,
            },
            payload,
        })
    }

    /// The content of a public derivative, rebuilt against its base's
    /// content. The base must be the one the header names.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::ContentMismatch`] for a sealed object, an object without
    /// a base, another base, or a payload that does not rebuild the content.
    #[cfg(any(test, feature = "testing"))]
    pub fn public_content_with_base(&self, base: &[u8]) -> Result<Vec<u8>, Bof1Error> {
        let mut at = base;
        self.public_content_with_base_at(&mut at, ContentId::public(base).digest)
    }

    /// `Self::public_content_with_base` against a base read by position
    /// whose content digest the caller verified to be `base_digest`: only
    /// the ranges the payload copies are read.
    ///
    /// # Errors
    ///
    /// As `Self::public_content_with_base`.
    pub fn public_content_with_base_at(
        &self,
        base: &mut dyn bud_codec::BaseAt,
        base_digest: [u8; 32],
    ) -> Result<Vec<u8>, Bof1Error> {
        let h = &self.header;
        if h.is_sealed() || h.base != Some(base_digest) {
            return Err(Bof1Error::ContentMismatch);
        }
        let content = bud_codec::decode_with_base_at(h.codec, &self.payload, base, h.content_len)
            .map_err(|_| Bof1Error::ContentMismatch)?;
        let id = ContentId {
            kind: ContentIdKind::Public,
            digest: h.content_digest,
            len: h.content_len,
        };
        if !id.matches_public(&content) {
            return Err(Bof1Error::ContentMismatch);
        }
        Ok(content)
    }

    /// The canonical binary encoding. A field is written exactly when its
    /// flag is set.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::Inconsistent`] when a flag and its field disagree: a flag
    /// without its field or a field without its flag, a sealed object that
    /// states a content length, or a payload length that is not the
    /// payload's. Nothing is written for such a header; zero bytes are never
    /// substituted for a missing field.
    pub fn encode(&self) -> Result<Vec<u8>, Bof1Error> {
        self.check_consistent()?;
        Ok(self.encode_checked())
    }

    /// Check that every flag and its field agree.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::Inconsistent`] naming the first field that disagrees.
    const fn check_consistent(&self) -> Result<(), Bof1Error> {
        let h = &self.header;
        if h.flags.has(Flags::HAS_BASE) != h.base.is_some() {
            return Err(Bof1Error::Inconsistent("base"));
        }
        if h.flags.has(Flags::LIVE) != h.prev_object.is_some() {
            return Err(Bof1Error::Inconsistent("prev_object"));
        }
        if h.flags.has(Flags::HAS_CONTEXT) != h.context_manifest.is_some() {
            return Err(Bof1Error::Inconsistent("context_manifest"));
        }
        if h.flags.has(Flags::SEALED) && h.content_len != 0 {
            return Err(Bof1Error::Inconsistent("content_len"));
        }
        // A shared dictionary is a public base: codec 12 codes public
        // content against the base the header names, and nothing else.
        if h.codec == bud_codec::codecs::SHARED_DICTIONARY
            && (h.flags.has(Flags::SEALED) || !h.flags.has(Flags::HAS_BASE))
        {
            return Err(Bof1Error::Inconsistent("codec 12 needs a public base"));
        }
        if h.payload_len != self.payload.len() as u64 {
            return Err(Bof1Error::Inconsistent("payload_len"));
        }
        Ok(())
    }

    fn encode_checked(&self) -> Vec<u8> {
        let mut out = self.header.encode_prefix();
        out.reserve(self.payload.len());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parse the canonical binary encoding.
    ///
    /// # Errors
    ///
    /// [`Bof1Error`] for any deviation from the canonical form: wrong magic or
    /// version, unknown flag, profile, codec or dictionary, a malformed or
    /// over-long varint, a truncated field, bytes after the payload, or a
    /// payload the meter does not cover.
    pub fn decode(input: &[u8], meter: &mut Meter) -> Result<Self, Bof1Error> {
        let (header, used) = Header::decode_prefix(input)?;
        let rest = input.get(used..).ok_or(Bof1Error::Truncated("payload"))?;
        let rest_len = rest.len() as u64;
        if rest_len < header.payload_len {
            return Err(Bof1Error::Truncated("payload"));
        }
        if rest_len > header.payload_len {
            return Err(Bof1Error::TrailingBytes(rest_len - header.payload_len));
        }
        meter.charge_bytes(header.payload_len)?;
        Ok(Self {
            header,
            payload: rest.to_vec(),
        })
    }

    /// The content of a public raw object, checked against its header. Other
    /// codecs decode in the codec crate; this is the raw path.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::ContentMismatch`] when the object is sealed, uses another
    /// codec, or its payload does not match the content length and digest.
    ///
    /// Convenience: public for the fuzz target `fuzz/fuzz_targets/bud_bof1_decode.rs`.
    pub fn raw_public_content(&self) -> Result<&[u8], Bof1Error> {
        let h = &self.header;
        if h.is_sealed() || h.codec != CODEC_RAW {
            return Err(Bof1Error::ContentMismatch);
        }
        let id = ContentId {
            kind: ContentIdKind::Public,
            digest: h.content_digest,
            len: h.content_len,
        };
        if !id.matches_public(&self.payload) {
            return Err(Bof1Error::ContentMismatch);
        }
        Ok(&self.payload)
    }

    /// The content of a public object, checked against its header. The
    /// payload decodes under the header's codec to exactly the content the
    /// header commits to.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::ContentMismatch`] when the object is sealed, the payload
    /// does not decode under the codec, or the decoded content does not match
    /// the content length and digest. [`Bof1Error::NeedsBases`] and
    /// [`Bof1Error::NeedsMachine`] for what is not rebuilt from the object
    /// alone.
    pub fn public_content(&self) -> Result<Vec<u8>, Bof1Error> {
        let h = &self.header;
        if h.is_sealed() {
            return Err(Bof1Error::ContentMismatch);
        }
        if h.codec == CODEC_RAW {
            return self.raw_public_content().map(<[u8]>::to_vec);
        }
        if h.codec == bud_codec::REFERENCE_MAP {
            return Err(Bof1Error::NeedsBases);
        }
        if h.codec == bud_codec::QRV {
            return Err(Bof1Error::NeedsMachine);
        }
        let content = bud_codec::decode(h.codec, &self.payload, h.content_len)
            .map_err(|_| Bof1Error::ContentMismatch)?;
        let id = ContentId {
            kind: ContentIdKind::Public,
            digest: h.content_digest,
            len: h.content_len,
        };
        if !id.matches_public(&content) {
            return Err(Bof1Error::ContentMismatch);
        }
        Ok(content)
    }

    /// The content of a public reference map (codec 28), rebuilt as a
    /// stream: the copies are read from `bases`, the content is written to
    /// `out`, and its length and digest are checked against the header as
    /// it passes. The caller keeps what was written only on `Ok`.
    ///
    /// # Errors
    ///
    /// [`Bof1Error::ContentMismatch`] for a sealed object, another codec, a
    /// map that does not decode, or content whose length or digest is not
    /// the header's.
    #[cfg(test)]
    fn map_content<B: bud_codec::BaseReader, W: std::io::Write>(
        &self,
        bases: &mut B,
        out: &mut W,
    ) -> Result<bud_codec::MapSummary, Bof1Error> {
        struct Checked<'a, W> {
            out: &'a mut W,
            id: PublicHasher,
        }
        impl<W: std::io::Write> std::io::Write for Checked<'_, W> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let n = self.out.write(buf)?;
                self.id.update(buf.get(..n).unwrap_or_default());
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.out.flush()
            }
        }
        let h = &self.header;
        if h.is_sealed() || h.codec != bud_codec::REFERENCE_MAP || h.flags.has(Flags::HAS_BASE) {
            return Err(Bof1Error::ContentMismatch);
        }
        let mut checked = Checked {
            out,
            id: PublicHasher::new(),
        };
        let summary =
            bud_codec::decode_map(self.payload.as_slice(), h.content_len, bases, &mut checked)
                .map_err(|_| Bof1Error::ContentMismatch)?;
        let id = checked.id.finish();
        if id.len != h.content_len || id.digest != h.content_digest {
            return Err(Bof1Error::ContentMismatch);
        }
        Ok(summary)
    }

    /// Enforce public-testnet launch admission on a parsed object. A live
    /// segment (bit1) is admitted with its `prev_object` link.
    ///
    /// # Errors
    ///
    /// Returns [`Bof1Error::Truncated`] for a live segment with no
    /// `prev_object`, [`Bof1Error::ContextNotOpen`] for a shared-context
    /// object, and [`Bof1Error::UnknownCodec`] for a codec that is not
    /// admitted at launch.
    pub const fn validate_testnet(&self) -> Result<(), Bof1Error> {
        // A constructed object is held to what decoding a stored one checks.
        if self.header.profile().is_none() {
            return Err(Bof1Error::UnknownProfile(self.header.profile as u64));
        }
        if !dictionary_is_registered(self.header.dictionary) {
            return Err(Bof1Error::UnknownDictionary(self.header.dictionary as u64));
        }
        if self.header.flags.has(Flags::SEALED) && self.header.content_len != 0 {
            return Err(Bof1Error::SealedContentLen);
        }
        if self.header.flags.has(Flags::HAS_BASE) && self.header.base.is_none() {
            return Err(Bof1Error::Truncated("base"));
        }
        if self.header.payload_len != self.payload.len() as u64 {
            return Err(Bof1Error::Inconsistent("payload_len"));
        }
        if self.header.flags.has(Flags::LIVE) && self.header.prev_object.is_none() {
            return Err(Bof1Error::Truncated("prev_object"));
        }
        if self.header.flags.has(Flags::HAS_CONTEXT) {
            return Err(Bof1Error::ContextNotOpen);
        }
        if !codec_is_open_on_testnet(self.header.codec) {
            return Err(Bof1Error::UnknownCodec(self.header.codec as u64));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meter() -> Meter {
        Meter::for_object(1 << 20)
    }

    #[test]
    fn the_unpadded_bit_stands_only_on_a_sealed_object() {
        assert_eq!(
            Flags::from_byte(Flags::UNPADDED),
            Err(Bof1Error::UnknownFlags(Flags::UNPADDED))
        );
        assert!(Flags::from_byte(Flags::SEALED | Flags::UNPADDED).is_ok());
        assert!(Flags::from_byte(1 << 5).is_err());
    }

    #[test]
    fn a_public_map_rebuilds_its_content_as_a_stream_and_checks_it() {
        let base: Vec<u8> = (0..100_000u32).map(|i| (i % 249) as u8).collect();
        let mut content = base[10..60_010].to_vec();
        content.extend_from_slice(b"and a line of its own");
        let mut w = bud_codec::MapWriter::new(&[ContentId::public(&base).digest]).unwrap();
        w.copy(0, 10, 60_000, 0).unwrap();
        w.literal(b"and a line of its own").unwrap();
        let (payload, len) = w.finish().unwrap();
        assert_eq!(len, content.len() as u64);
        let obj = Object::public_map(payload, ContentId::public(&content)).unwrap();
        assert!(obj.validate_testnet().is_ok());
        assert!(!obj.header.flags.has(Flags::HAS_BASE));
        assert_eq!(obj.public_content(), Err(Bof1Error::NeedsBases));
        let mut video = obj.clone();
        video.header.codec = bud_codec::QRV;
        assert_eq!(video.public_content(), Err(Bof1Error::NeedsMachine));
        let encoded = obj.encode().unwrap();
        let back = Object::decode(&encoded, &mut meter()).unwrap();
        struct One<'a>(&'a [u8]);
        impl bud_codec::BaseReader for One<'_> {
            fn read(
                &mut self,
                _: u64,
                offset: u64,
                buf: &mut [u8],
            ) -> Result<(), bud_codec::CodecError> {
                let at = usize::try_from(offset).unwrap();
                buf.copy_from_slice(&self.0[at..at + buf.len()]);
                Ok(())
            }
        }
        let mut out = Vec::new();
        back.map_content(&mut One(&base), &mut out).unwrap();
        assert_eq!(out, content);
        // Another base rebuilds other bytes, and the digest refuses them.
        let other: Vec<u8> = base.iter().map(|b| b ^ 1).collect();
        assert_eq!(
            back.map_content(&mut One(&other), &mut Vec::new()),
            Err(Bof1Error::ContentMismatch)
        );
    }

    /// Public content above the old 64 MiB codec ceiling: the selected
    /// payload is the block frame, and the object decodes and opens through
    /// the same block decoder the sealed path uses.
    #[test]
    fn public_content_past_64_mib_round_trips_through_the_frame() {
        let len = (64usize << 20) + 1;
        let content: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let selected = bud_codec::select(&content);
        assert_eq!(selected.codec, bud_codec::BLOCK_FRAME);
        let obj = Object::public_coded(selected.codec, selected.payload, &content).unwrap();
        let bytes = obj.encode().unwrap();
        let back = Object::decode(&bytes, &mut Meter::new(4 * len as u64, 1 << 20)).unwrap();
        assert_eq!(back.public_content().unwrap(), content);
    }

    #[test]
    fn raw_object_round_trips_and_is_at_most_header_larger() {
        let content = b"hello, budlum".repeat(10);
        let obj = Object::raw_public(&content);
        let bytes = obj.encode().unwrap();
        let back = Object::decode(&bytes, &mut meter()).unwrap();
        assert_eq!(back, obj);
        assert_eq!(back.raw_public_content().unwrap(), &content[..]);
        let header_len = bytes.len() - content.len();
        assert!(
            header_len <= 2 + 1 + 1 + 1 + 1 + 1 + 9 + 32 + 9,
            "{header_len}"
        );
    }

    #[test]
    fn bof1_golden_header() {
        let obj = Object::raw_public(b"abc");
        let bytes = obj.encode().unwrap();
        let mut want = vec![b'B', b'D', 1, 0, 0, 0, 0, 3];
        want.extend_from_slice(
            &hex::decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap(),
        );
        want.push(3);
        want.extend_from_slice(b"abc");
        assert_eq!(bytes, want);
    }

    #[test]
    fn non_canonical_objects_are_refused() {
        let good = Object::raw_public(b"abc").encode().unwrap();
        let mut m = meter();

        let mut b = good.clone();
        b[0] = b'X';
        assert_eq!(Object::decode(&b, &mut m), Err(Bof1Error::BadMagic));

        let mut b = good.clone();
        b[2] = 2;
        assert_eq!(Object::decode(&b, &mut m), Err(Bof1Error::BadVersion(2)));

        let mut b = good.clone();
        b[3] = 0x10;
        assert_eq!(
            Object::decode(&b, &mut m),
            Err(Bof1Error::UnknownFlags(0x10))
        );

        let mut b = good.clone();
        b[3] = Flags::HAS_CONTEXT;
        assert_eq!(
            Object::decode(&b, &mut m),
            Err(Bof1Error::Truncated("context_manifest"))
        );

        let mut ctx_obj = Object::raw_public(b"abc");
        ctx_obj.header.flags = Flags::from_byte(Flags::HAS_CONTEXT).unwrap();
        ctx_obj.header.context_manifest = Some([0x55u8; 32]);
        let decoded_ctx = Object::decode(&ctx_obj.encode().unwrap(), &mut m).unwrap();
        assert_eq!(decoded_ctx, ctx_obj);
        assert!(decoded_ctx.header.flags.has(Flags::HAS_CONTEXT));
        assert_eq!(
            decoded_ctx.validate_testnet(),
            Err(Bof1Error::ContextNotOpen)
        );

        let mut b = good.clone();
        b[4] = 1;
        assert_eq!(
            Object::decode(&b, &mut m),
            Err(Bof1Error::UnknownProfile(1))
        );

        let mut b = good.clone();
        b[5] = 9;
        assert_eq!(Object::decode(&b, &mut m), Err(Bof1Error::UnknownCodec(9)));

        let mut b = good.clone();
        b[6] = 1;
        assert_eq!(
            Object::decode(&b, &mut m),
            Err(Bof1Error::UnknownDictionary(1))
        );

        let mut b = good.clone();
        b.push(0);
        assert_eq!(Object::decode(&b, &mut m), Err(Bof1Error::TrailingBytes(1)));

        let b = &good[..good.len() - 1];
        assert_eq!(
            Object::decode(b, &mut m),
            Err(Bof1Error::Truncated("payload"))
        );

        for cut in 0..good.len() - 3 {
            assert!(
                Object::decode(&good[..cut], &mut m).is_err(),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn sealed_object_must_hide_the_content_length() {
        let mut obj = Object::raw_public(b"abc");
        obj.header.flags = Flags::from_byte(Flags::SEALED).unwrap();
        // The encoder refuses to write a sealed header with a length, so
        // the bytes a hostile writer would send are built unchecked.
        assert_eq!(obj.encode(), Err(Bof1Error::Inconsistent("content_len")));
        let b = obj.encode_checked();
        assert_eq!(
            Object::decode(&b, &mut meter()),
            Err(Bof1Error::SealedContentLen)
        );
        obj.header.content_len = 0;
        let parsed = Object::decode(&obj.encode().unwrap(), &mut meter()).unwrap();
        assert!(parsed.header.is_sealed());
        assert_eq!(
            parsed.raw_public_content(),
            Err(Bof1Error::ContentMismatch),
            "a sealed object is never read as public content"
        );
    }

    #[test]
    fn a_huge_declared_payload_allocates_nothing() {
        let mut b = Object::raw_public(b"").encode().unwrap();
        // Rewrite payload_len (the last byte, 0) as 2^62 with nine bytes.
        b.pop();
        varint::write(&mut b, 1 << 62);
        assert_eq!(
            Object::decode(&b, &mut meter()),
            Err(Bof1Error::Truncated("payload"))
        );
    }

    #[test]
    fn the_meter_bounds_the_payload_copy() {
        let b = Object::raw_public(&[7u8; 100]).encode().unwrap();
        let mut small = Meter::new(99, 10);
        assert!(matches!(
            Object::decode(&b, &mut small),
            Err(Bof1Error::Budget(MeterError::Bytes { asked: 100, .. }))
        ));
    }

    #[test]
    fn tampered_payload_does_not_match_the_content() {
        let mut obj = Object::raw_public(b"abc");
        obj.payload = b"axc".to_vec();
        assert_eq!(obj.raw_public_content(), Err(Bof1Error::ContentMismatch));
    }

    #[test]
    fn base_and_live_fields_round_trip() {
        let mut obj = Object::raw_public(b"delta");
        obj.header.flags = Flags::from_byte(Flags::HAS_BASE | Flags::LIVE).unwrap();
        obj.header.base = Some([1u8; 32]);
        obj.header.prev_object = Some([2u8; 32]);
        let back = Object::decode(&obj.encode().unwrap(), &mut meter()).unwrap();
        assert_eq!(back, obj);
        assert_eq!(back.validate_testnet(), Ok(()));
    }

    #[test]
    fn testnet_codec_set() {
        assert!(codec_is_open_on_testnet(CODEC_RAW));
        // Reserved ids are not codecs at all.
        for id in [9, 23, 24, 25, 26] {
            assert!(!codec_is_registered(id));
            assert!(!codec_is_open_on_testnet(id));
        }
        // Registered and decodable, but not admitted on the public testnet:
        // the closed rows and the two rows behind their activation gate.
        for id in [6, 7, 8, 13] {
            assert!(codec_is_registered(id));
            assert!(!codec_is_open_on_testnet(id));
        }
        // The block frame and the shared dictionary are open.
        assert!(codec_is_open_on_testnet(27));
        assert!(codec_is_open_on_testnet(
            bud_codec::codecs::SHARED_DICTIONARY
        ));
    }

    #[test]
    fn a_live_segment_is_admitted_with_its_link() {
        let mut obj = Object::raw_public(b"segment");
        obj.header.flags = Flags::from_byte(Flags::LIVE).unwrap();
        assert_eq!(
            obj.validate_testnet(),
            Err(Bof1Error::Truncated("prev_object"))
        );
        obj.header.prev_object = Some([4u8; 32]);
        assert_eq!(obj.validate_testnet(), Ok(()));
    }

    #[test]
    fn testnet_validation_refuses_what_decoding_would_refuse() {
        let ok = Object::raw_public(b"hello");
        assert_eq!(ok.validate_testnet(), Ok(()));

        let mut bad_profile = ok.clone();
        bad_profile.header.profile = 1;
        assert_eq!(
            bad_profile.validate_testnet(),
            Err(Bof1Error::UnknownProfile(1))
        );

        let mut bad_dictionary = ok.clone();
        bad_dictionary.header.dictionary = 1;
        assert_eq!(
            bad_dictionary.validate_testnet(),
            Err(Bof1Error::UnknownDictionary(1))
        );

        let mut short_payload = ok;
        short_payload.payload.pop();
        assert_eq!(
            short_payload.validate_testnet(),
            Err(Bof1Error::Inconsistent("payload_len"))
        );
    }
}
