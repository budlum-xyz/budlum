//! The canonical text form of a BOF-1 object, version 2.
//!
//! The text is for showing, copying and carrying an object; it is never
//! stored. Its alphabet is URL-safe unpadded base64, which every surface
//! copies safely. A text bound for a QR symbol uses Base45 instead (see
//! `single_frame`). Nothing a reader can derive is written, and an object
//! has exactly one text.
//!
//! `src/bin/support/storage_text.rs` sniffs a text by [`TEXT_MAGIC`] before it
//! parses it.

use super::bof1::{Bof1Error, Flags, Header, Object};
use super::cores::{both, pieces};
use super::limits::Profile;
use super::meter::Meter;
use super::segment::{object_commitment, segment_digest, ObjectCommitment, Segmentation};
use std::array::from_fn;
use std::io::{BufRead, Read, Write};
use std::sync::LazyLock;

impl Object {
    /// Render the canonical text form, version 2: `BUD-OBJECT 1`, the
    /// header lines, then for each segment one line naming its index, its
    /// source symbol count and its root, followed by its symbols in order,
    /// one URL-safe unpadded base64 line per symbol (every line the length
    /// of a full symbol but the segment's last), and `end commitment=<64
    /// hex>`. Nothing a reader can derive is written: no repair lines, no
    /// per-line indices, no timing. An object has exactly one text.
    ///
    /// # Errors
    ///
    /// Returns [`Bof1Error`] if the header profile cannot segment the object.
    #[cfg(any(test, feature = "testing"))]
    pub fn encode_text(&self) -> Result<String, Bof1Error> {
        use std::fmt::Write as _;
        let profile = self
            .header
            .profile()
            .ok_or(Bof1Error::UnknownProfile(u64::from(self.header.profile)))?;
        let bin = self.encode()?;
        let seg = super::segment::Segmentation::new(bin.len() as u64, &profile)
            .ok_or(Bof1Error::TextFormat("segmentation"))?;
        let sym_size = usize::from(profile.symbol_size);
        let mut segments = Vec::new();
        for index in 0..seg.count() {
            let r = seg
                .byte_range(index)
                .ok_or(Bof1Error::TextFormat("segment range"))?;
            let s = usize::try_from(r.start).map_err(|_| Bof1Error::TextFormat("range"))?;
            let e = usize::try_from(r.end).map_err(|_| Bof1Error::TextFormat("range"))?;
            let bytes = bin
                .get(s..e)
                .ok_or(Bof1Error::TextFormat("segment slice"))?;
            segments.push((index, bytes, super::segment::segment_digest(index, bytes)));
        }
        let digests: Vec<[u8; 32]> = segments.iter().map(|(_, _, d)| *d).collect();
        let commitment = super::segment::object_commitment(&digests);

        let mut out = String::with_capacity(bin.len().saturating_mul(4) / 3 + 512);
        out.push_str(TEXT_MAGIC);
        out.push('\n');
        if self.header.flags.bits() == 0 {
            let _ = writeln!(
                out,
                "profile {} codec {} dictionary {}",
                self.header.profile, self.header.codec, self.header.dictionary
            );
        } else {
            let _ = writeln!(
                out,
                "profile {} codec {} dictionary {} flags {}",
                self.header.profile,
                self.header.codec,
                self.header.dictionary,
                self.header.flags.bits()
            );
        }
        if let Some(base) = &self.header.base {
            let _ = writeln!(out, "base {}", hex::encode(base));
        }
        if let Some(prev) = &self.header.prev_object {
            let _ = writeln!(out, "prev_object {}", hex::encode(prev));
        }
        let _ = writeln!(
            out,
            "content len={} digest={}",
            self.header.content_len,
            hex::encode(self.header.content_digest)
        );
        let _ = writeln!(out, "payload len={}", self.payload.len());
        for (index, bytes, root) in &segments {
            let k = bytes.len().div_ceil(sym_size.max(1));
            let _ = writeln!(out, "segment {index} k={k} root={}", hex::encode(root));
            for symbol in bytes.chunks(sym_size.max(1)) {
                out.push_str(&base64url_encode(symbol));
                out.push('\n');
            }
        }
        let _ = writeln!(out, "end commitment={}", hex::encode(commitment));
        Ok(out)
    }

    /// Parse the canonical text form back into an [`Object`]: every segment
    /// must match the root its line names, the whole the trailing
    /// commitment, and the text must be the one [`Self::encode_text`]
    /// writes for the object, so any change of a single character is
    /// refused.
    ///
    /// # Errors
    ///
    /// Returns [`Bof1Error`] on syntax, bounds, header, root or commitment
    /// mismatch, or a text that is not canonical.
    #[cfg(test)]
    fn decode_text(text: &str, meter: &mut Meter) -> Result<Self, Bof1Error> {
        if text.is_empty() || !text.ends_with('\n') {
            return Err(Bof1Error::TextFormat("missing trailing newline"));
        }
        let body = text
            .strip_suffix('\n')
            .ok_or(Bof1Error::TextFormat("newline"))?;
        let mut lines = body.split('\n');
        if lines.next() != Some(TEXT_MAGIC) {
            return Err(Bof1Error::TextFormat("bad magic line"));
        }
        let prof_line = lines
            .next()
            .ok_or(Bof1Error::TextFormat("missing profile line"))?;
        let prof_tokens: Vec<&str> = prof_line.split(' ').collect();
        if (prof_tokens.len() != 6 && prof_tokens.len() != 8)
            || prof_tokens.first().copied() != Some("profile")
            || prof_tokens.get(2).copied() != Some("codec")
            || prof_tokens.get(4).copied() != Some("dictionary")
        {
            return Err(Bof1Error::TextFormat("bad profile line"));
        }
        let token = |i: usize| {
            prof_tokens
                .get(i)
                .copied()
                .ok_or(Bof1Error::TextFormat("profile line"))
        };
        let profile_id = parse_strict_u16(token(1)?)?;
        let profile =
            Profile::by_id(profile_id).ok_or(Bof1Error::UnknownProfile(u64::from(profile_id)))?;
        let sym_size = usize::from(profile.symbol_size).max(1);
        let full_line = sym_size.saturating_mul(4).div_ceil(3);
        let flags_byte = if prof_tokens.len() == 8 {
            if token(6)? != "flags" {
                return Err(Bof1Error::TextFormat("bad flags keyword"));
            }
            u8::try_from(parse_strict_u16(token(7)?)?)
                .ok()
                .filter(|b| *b != 0)
                .ok_or(Bof1Error::TextFormat("non-canonical flags"))?
        } else {
            0u8
        };
        let flags = Flags::from_byte(flags_byte)?;
        let mut next_line = lines
            .next()
            .ok_or(Bof1Error::TextFormat("missing content line"))?;
        if flags.has(Flags::HAS_BASE) {
            decode_strict_lower_hex32(
                next_line
                    .strip_prefix("base ")
                    .ok_or(Bof1Error::TextFormat("missing base line"))?,
            )?;
            next_line = lines
                .next()
                .ok_or(Bof1Error::TextFormat("missing line after base"))?;
        }
        if flags.has(Flags::LIVE) {
            decode_strict_lower_hex32(
                next_line
                    .strip_prefix("prev_object ")
                    .ok_or(Bof1Error::TextFormat("missing prev_object line"))?,
            )?;
            next_line = lines
                .next()
                .ok_or(Bof1Error::TextFormat("missing line after prev_object"))?;
        }
        if !next_line.starts_with("content len=") {
            return Err(Bof1Error::TextFormat("bad content line"));
        }
        let payload_line = lines
            .next()
            .ok_or(Bof1Error::TextFormat("missing payload line"))?;
        if !payload_line.starts_with("payload len=") {
            return Err(Bof1Error::TextFormat("bad payload line"));
        }

        let mut raw_object = Vec::new();
        let mut roots = Vec::new();
        let mut segment: Option<TextSegment> = None;
        let mut taken = 0u64;
        let mut expected_commitment = None;
        for line in lines.by_ref() {
            if let Some(commit_hex) = line.strip_prefix("end commitment=") {
                close_segment(&mut segment, taken, &raw_object, &mut roots)?;
                expected_commitment = Some(decode_strict_lower_hex32(commit_hex)?);
                break;
            }
            if let Some(rest) = line.strip_prefix("segment ") {
                close_segment(&mut segment, taken, &raw_object, &mut roots)?;
                let mut parts = rest.split(' ');
                let index = parse_strict_u64(parts.next().unwrap_or_default())?;
                let k = parse_strict_u64(
                    parts
                        .next()
                        .and_then(|p| p.strip_prefix("k="))
                        .ok_or(Bof1Error::TextFormat("bad segment line"))?,
                )?;
                let root = decode_strict_lower_hex32(
                    parts
                        .next()
                        .and_then(|p| p.strip_prefix("root="))
                        .ok_or(Bof1Error::TextFormat("bad segment line"))?,
                )?;
                if parts.next().is_some() || index != roots.len() as u64 || k == 0 {
                    return Err(Bof1Error::TextFormat("bad segment line"));
                }
                segment = Some((index, k, root, raw_object.len()));
                taken = 0;
                continue;
            }
            let Some((_, k, _, _)) = segment else {
                return Err(Bof1Error::TextFormat("symbol outside a segment"));
            };
            if taken >= k || line.is_empty() || line.len() > full_line {
                return Err(Bof1Error::TextFormat("bad symbol line"));
            }
            let symbol = base64url_decode(line)?;
            meter.charge_bytes(symbol.len() as u64)?;
            raw_object.extend_from_slice(&symbol);
            taken = taken.saturating_add(1);
        }
        if lines.next().is_some() {
            return Err(Bof1Error::TextFormat("lines after end"));
        }
        let expected_commitment =
            expected_commitment.ok_or(Bof1Error::TextFormat("missing end commitment"))?;
        if super::segment::object_commitment(&roots) != expected_commitment {
            return Err(Bof1Error::CommitmentMismatch);
        }
        let decoded = Self::decode(&raw_object, meter)?;
        if decoded.header.profile != profile_id || decoded.encode_text()? != text {
            return Err(Bof1Error::TextFormat("non-canonical text"));
        }
        Ok(decoded)
    }
}

/// The most object bytes read before the header must parse.
const MAX_HEADER_PREFIX: u64 = 4096;

/// The longest header line a text may carry.
const MAX_HEADER_LINE: usize = 512;

/// The header lines of an object's text, each with its line end: what
/// [`Object::encode_text`] writes between the magic and the first segment.
fn header_text(h: &Header) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if h.flags.bits() == 0 {
        let _ = writeln!(
            out,
            "profile {} codec {} dictionary {}",
            h.profile, h.codec, h.dictionary
        );
    } else {
        let _ = writeln!(
            out,
            "profile {} codec {} dictionary {} flags {}",
            h.profile,
            h.codec,
            h.dictionary,
            h.flags.bits()
        );
    }
    if let Some(base) = &h.base {
        let _ = writeln!(out, "base {}", hex::encode(base));
    }
    if let Some(prev) = &h.prev_object {
        let _ = writeln!(out, "prev_object {}", hex::encode(prev));
    }
    let _ = writeln!(
        out,
        "content len={} digest={}",
        h.content_len,
        hex::encode(h.content_digest)
    );
    let _ = writeln!(out, "payload len={}", h.payload_len);
    out
}

fn put(out: &mut dyn Write, bytes: &[u8]) -> Result<(), Bof1Error> {
    out.write_all(bytes)
        .map_err(|_| Bof1Error::TextFormat("text write"))
}

/// Write the canonical text of an object of `object_len` bytes read from
/// `object`, segment by segment: the bytes `Object::encode_text` writes
/// for it, with one segment in memory whatever the object's length. Each
/// segment's root is computed as its bytes are read; the commitment is
/// written last. Returns the commitment.
///
/// # Errors
///
/// [`Bof1Error`] for bytes that are no object of `object_len` bytes, a
/// profile that is not registered, a read or a write that fails.
pub fn write_text_stream(
    object: &mut dyn Read,
    object_len: u64,
    out: &mut dyn Write,
) -> Result<ObjectCommitment, Bof1Error> {
    let read_err = |_| Bof1Error::TextFormat("object read");
    let head_len = usize::try_from(object_len.min(MAX_HEADER_PREFIX))
        .map_err(|_| Bof1Error::TextFormat("object length"))?;
    let mut buf = vec![0u8; head_len];
    object.read_exact(&mut buf).map_err(read_err)?;
    let (header, used) = Header::decode_prefix(&buf)?;
    if (used as u64).checked_add(header.payload_len) != Some(object_len) {
        return Err(Bof1Error::TextFormat("object length"));
    }
    let profile = header
        .profile()
        .ok_or(Bof1Error::UnknownProfile(u64::from(header.profile)))?;
    let seg =
        Segmentation::new(object_len, &profile).ok_or(Bof1Error::TextFormat("segmentation"))?;
    let sym_size = usize::from(profile.symbol_size).max(1);
    put(out, TEXT_MAGIC.as_bytes())?;
    put(out, b"\n")?;
    put(out, header_text(&header).as_bytes())?;
    let mut digests = Vec::new();
    let line = b64url_len(sym_size) + 1;
    let mut lines = Vec::new();
    for index in 0..seg.count() {
        let len = usize::try_from(seg.len(index).ok_or(Bof1Error::TextFormat("segment"))?)
            .map_err(|_| Bof1Error::TextFormat("segment"))?;
        let have = if index == 0 { buf.len() } else { 0 };
        if have > len {
            return Err(Bof1Error::TextFormat("segment"));
        }
        buf.resize(len, 0);
        object
            .read_exact(buf.get_mut(have..).unwrap_or_default())
            .map_err(read_err)?;
        // Every line but the last is a full symbol's.
        let short = len % sym_size;
        let tail = if short == 0 { 0 } else { b64url_len(short) + 1 };
        lines.resize(len / sym_size * line + tail, 0);
        let write = |symbol: &[u8], line: &mut [u8]| {
            if let Some((end, text)) = line.split_last_mut() {
                *end = b'\n';
                base64url_into(symbol, text);
            }
            true
        };
        let (root, _) = both(
            || segment_digest(index, &buf),
            || pieces(&buf, sym_size, &mut lines, line, write),
        );
        digests.push(root);
        let k = len.div_ceil(sym_size).max(1);
        put(
            out,
            format!("segment {index} k={k} root={}\n", hex::encode(root)).as_bytes(),
        )?;
        put(out, &lines)?;
        buf.clear();
    }
    let commitment = object_commitment(&digests);
    put(
        out,
        format!("end commitment={}\n", hex::encode(commitment)).as_bytes(),
    )?;
    Ok(commitment)
}

/// The length in bytes of the canonical text of an object of `object_len`
/// bytes whose header is `header`, known before any symbol is read: what a
/// server names as the length of a text it streams. `None` for a header
/// whose profile is not registered or a length that does not segment.
#[must_use]
pub fn text_len(header: &Header, object_len: u64) -> Option<u64> {
    let profile = header.profile()?;
    let seg = Segmentation::new(object_len, &profile)?;
    let sym = u64::from(profile.symbol_size).max(1);
    // Unpadded base64 of `n` bytes, and its line end.
    let line = |n: u64| {
        (n / 3) * 4
            + match n % 3 {
                0 => 0,
                1 => 2,
                _ => 3,
            }
            + 1
    };
    let digits = |n: u64| u64::try_from(n.to_string().len()).ok();
    let mut total = u64::try_from(TEXT_MAGIC.len() + 1 + header_text(header).len()).ok()?;
    for index in 0..seg.count() {
        let len = seg.len(index)?;
        let k = len.div_ceil(sym).max(1);
        // `segment <i> k=<k> root=<64 hex>` and its line end.
        total = total.checked_add(8 + digits(index)? + 3 + digits(k)? + 6 + 64 + 1)?;
        let full = len / sym;
        total = total.checked_add(full.checked_mul(line(sym))?)?;
        if len % sym != 0 {
            total = total.checked_add(line(len % sym))?;
        }
    }
    // `end commitment=<64 hex>` and its line end.
    total.checked_add(15 + 64 + 1)
}

/// What a text read by [`read_text_stream`] holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextObject {
    /// The object's header.
    pub header: Header,
    /// The object length.
    pub object_len: u64,
    /// The commitment its last line names, which its segments make.
    pub commitment: ObjectCommitment,
}

/// One line of a text without its line end; `None` at the end of input. A
/// last line with no line end, or a line longer than `max`, is refused.
fn next_line<R: BufRead>(input: &mut R, max: usize) -> Result<Option<Vec<u8>>, Bof1Error> {
    let mut line = Vec::new();
    Ok(more_line(input, max, &mut line)?.then_some(line))
}

/// [`next_line`] put at the end of `line`; `false` at the end of input.
fn more_line<R: BufRead>(input: &mut R, max: usize, line: &mut Vec<u8>) -> Result<bool, Bof1Error> {
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let read = input
        .by_ref()
        .take(limit)
        .read_until(b'\n', line)
        .map_err(|_| Bof1Error::TextFormat("text read"))?;
    if read == 0 {
        return Ok(false);
    }
    if line.pop() != Some(b'\n') {
        return Err(Bof1Error::TextFormat("missing trailing newline"));
    }
    Ok(true)
}

fn line_str(line: &[u8]) -> Result<&str, Bof1Error> {
    std::str::from_utf8(line).map_err(|_| Bof1Error::TextFormat("not text"))
}

/// A text on its way in: the open segment's symbol lines, laid end to end,
/// and what its closed segments said.
struct Reading {
    /// The header lines the text began with.
    head: String,
    profile: Profile,
    /// The length of a full symbol's line.
    full_line: usize,
    /// The open segment's index, symbol count and root.
    open: Option<(u64, u64, [u8; 32])>,
    /// Symbol lines of it read so far.
    taken: u64,
    lines: Vec<u8>,
    bytes: Vec<u8>,
    roots: Vec<[u8; 32]>,
    header: Option<(Header, usize)>,
    total: u64,
    last_len: Option<u64>,
}

impl Reading {
    /// Open the segment `line` names.
    fn open(&mut self, line: &str) -> Result<(), Bof1Error> {
        let bad = || Bof1Error::TextFormat("bad segment line");
        let mut parts = line.split(' ').skip(1);
        let index = parse_strict_u64(parts.next().unwrap_or_default())?;
        let k = parts.next().and_then(|p| p.strip_prefix("k="));
        let k = parse_strict_u64(k.ok_or_else(bad)?)?;
        let root = parts.next().and_then(|p| p.strip_prefix("root="));
        let root = decode_strict_lower_hex32(root.ok_or_else(bad)?)?;
        if parts.next().is_some() || index != self.roots.len() as u64 || k == 0 {
            return Err(bad());
        }
        self.open = Some((index, k, root));
        self.taken = 0;
        Ok(())
    }

    /// Close the open segment: its bytes go to `out` once its root holds.
    fn close(&mut self, out: &mut dyn Write) -> Result<(), Bof1Error> {
        let Some((index, k, root)) = self.open.take() else {
            return Ok(());
        };
        let full = self.full_line.max(1);
        let size = b64url_bytes(full);
        let last = self.lines.len() % full;
        let len = self.lines.len() / full * size + b64url_bytes(last);
        self.bytes.resize(len, 0);
        if !pieces(&self.lines, full, &mut self.bytes, size, base64url_from) {
            return Err(Bof1Error::TextFormat("bad base64url"));
        }
        if self.taken != k || segment_digest(index, &self.bytes) != root {
            return Err(Bof1Error::TextFormat("segment does not match its root"));
        }
        let len = len as u64;
        if len > self.profile.segment_bytes() {
            return Err(Bof1Error::TextFormat("non-canonical text"));
        }
        if index == 0 {
            let (h, used) = Header::decode_prefix(&self.bytes)?;
            if header_text(&h) != self.head || h.profile != self.profile.id {
                return Err(Bof1Error::TextFormat("non-canonical text"));
            }
            self.header = Some((h, used));
        }
        put(out, &self.bytes)?;
        self.total = self.total.saturating_add(len);
        self.last_len = Some(len);
        self.roots.push(root);
        self.lines.clear();
        Ok(())
    }
}

/// Read a canonical text line by line and write the object's bytes to
/// `out`, a segment once its root holds. The text must be the one
/// `Object::encode_text` writes for the object, checked without
/// encoding it again: the header lines are the header the first bytes
/// carry, every symbol line is full but a segment's last, every segment
/// but the last is full, unused base64 bits are zero and the segments make
/// the commitment the last line names. It accepts exactly the texts
/// `Object::decode_text` accepts. Bytes reach `out` before the end is
/// checked: a caller writes to a temporary file.
///
/// # Errors
///
/// [`Bof1Error`] for a text that is not canonical, a root or commitment
/// that does not hold, the meter, or a write that fails.
pub fn read_text_stream<R: BufRead>(
    mut input: R,
    out: &mut dyn Write,
    meter: &mut Meter,
) -> Result<TextObject, Bof1Error> {
    let missing = |what| move || Bof1Error::TextFormat(what);
    let magic = next_line(&mut input, MAX_HEADER_LINE)?.ok_or_else(missing("bad magic line"))?;
    if magic != TEXT_MAGIC.as_bytes() {
        return Err(Bof1Error::TextFormat("bad magic line"));
    }
    let prof_line =
        next_line(&mut input, MAX_HEADER_LINE)?.ok_or_else(missing("missing profile line"))?;
    let prof_line = line_str(&prof_line)?.to_owned();
    let tokens: Vec<&str> = prof_line.split(' ').collect();
    if (tokens.len() != 6 && tokens.len() != 8)
        || tokens.first().copied() != Some("profile")
        || tokens.get(2).copied() != Some("codec")
        || tokens.get(4).copied() != Some("dictionary")
    {
        return Err(Bof1Error::TextFormat("bad profile line"));
    }
    let token = |i: usize| {
        tokens
            .get(i)
            .copied()
            .ok_or(Bof1Error::TextFormat("profile line"))
    };
    let profile_id = parse_strict_u16(token(1)?)?;
    let profile =
        Profile::by_id(profile_id).ok_or(Bof1Error::UnknownProfile(u64::from(profile_id)))?;
    let sym_size = usize::from(profile.symbol_size).max(1);
    let full_line = sym_size.saturating_mul(4).div_ceil(3);
    let flags_byte = if tokens.len() == 8 {
        if token(6)? != "flags" {
            return Err(Bof1Error::TextFormat("bad flags keyword"));
        }
        u8::try_from(parse_strict_u16(token(7)?)?)
            .ok()
            .filter(|b| *b != 0)
            .ok_or(Bof1Error::TextFormat("non-canonical flags"))?
    } else {
        0u8
    };
    let flags = Flags::from_byte(flags_byte)?;
    let mut head = prof_line.clone();
    head.push('\n');
    let mut optional = Vec::new();
    if flags.has(Flags::HAS_BASE) {
        optional.push("base ");
    }
    if flags.has(Flags::LIVE) {
        optional.push("prev_object ");
    }
    for prefix in optional {
        let line =
            next_line(&mut input, MAX_HEADER_LINE)?.ok_or_else(missing("missing header line"))?;
        let line = line_str(&line)?;
        decode_strict_lower_hex32(
            line.strip_prefix(prefix)
                .ok_or(Bof1Error::TextFormat("missing header line"))?,
        )?;
        head.push_str(line);
        head.push('\n');
    }
    for prefix in ["content len=", "payload len="] {
        let line =
            next_line(&mut input, MAX_HEADER_LINE)?.ok_or_else(missing("missing header line"))?;
        let line = line_str(&line)?;
        if !line.starts_with(prefix) {
            return Err(Bof1Error::TextFormat("bad header line"));
        }
        head.push_str(line);
        head.push('\n');
    }

    let segment_bytes = profile.segment_bytes();
    let line_max = full_line.max(MAX_HEADER_LINE);
    let mut read = Reading {
        head,
        profile,
        full_line,
        open: None,
        taken: 0,
        lines: Vec::new(),
        bytes: Vec::new(),
        roots: Vec::new(),
        header: None,
        total: 0,
        last_len: None,
    };
    let commitment = loop {
        let start = read.lines.len();
        if !more_line(&mut input, line_max, &mut read.lines)? {
            return Err(Bof1Error::TextFormat("missing end commitment"));
        }
        let line = read.lines.get(start..).unwrap_or_default();
        // A space or an equals sign is in no symbol line.
        if line.starts_with(b"end commitment=") || line.starts_with(b"segment ") {
            let line = read.lines.split_off(start);
            let line = line_str(&line)?;
            read.close(out)?;
            if let Some(commit_hex) = line.strip_prefix("end commitment=") {
                break decode_strict_lower_hex32(commit_hex)?;
            }
            // Every segment but the last is full.
            if read.last_len.is_some_and(|l| l != segment_bytes) {
                return Err(Bof1Error::TextFormat("non-canonical text"));
            }
            read.open(line)?;
            continue;
        }
        let Some((_, k, _)) = read.open else {
            return Err(Bof1Error::TextFormat("symbol outside a segment"));
        };
        let len = line.len();
        if read.taken >= k || len == 0 || len > full_line {
            return Err(Bof1Error::TextFormat("bad symbol line"));
        }
        // Every symbol line is full but a segment's last.
        if read.taken + 1 < k && len != full_line {
            return Err(Bof1Error::TextFormat("non-canonical text"));
        }
        meter.charge_bytes(b64url_bytes(len) as u64)?;
        read.taken += 1;
    };
    if next_line(&mut input, line_max)?.is_some() {
        return Err(Bof1Error::TextFormat("lines after end"));
    }
    if object_commitment(&read.roots) != commitment {
        return Err(Bof1Error::CommitmentMismatch);
    }
    let (header, used) = read
        .header
        .ok_or(Bof1Error::TextFormat("missing segment"))?;
    if (used as u64).checked_add(header.payload_len) != Some(read.total) {
        return Err(Bof1Error::TextFormat("non-canonical text"));
    }
    meter.charge_bytes(header.payload_len)?;
    Ok(TextObject {
        header,
        object_len: read.total,
        commitment,
    })
}

/// One segment of a text, as its line names it: index, symbol count, root
/// and where its bytes start.
#[cfg(test)]
type TextSegment = (u64, u64, [u8; 32], usize);

/// Close the open segment of a text: its symbol count and root must hold.
#[cfg(test)]
fn close_segment(
    segment: &mut Option<TextSegment>,
    taken: u64,
    raw_object: &[u8],
    roots: &mut Vec<[u8; 32]>,
) -> Result<(), Bof1Error> {
    if let Some((index, k, root, start)) = segment.take() {
        let bytes = raw_object
            .get(start..)
            .ok_or(Bof1Error::TextFormat("segment slice"))?;
        if taken != k || super::segment::segment_digest(index, bytes) != root {
            return Err(Bof1Error::TextFormat("segment does not match its root"));
        }
        roots.push(root);
    }
    Ok(())
}

/// The first line of an object's text form.
pub const TEXT_MAGIC: &str = "BUD-OBJECT 1";

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// What a character adds to the 24 bits of its four, by its place among
/// them. Anything else sets the top bit.
static B64URL_VALUES: LazyLock<[[u32; 256]; 4]> = LazyLock::new(|| {
    let value = |c: usize| {
        let at = B64URL_ALPHABET.iter().position(|a| usize::from(*a) == c)?;
        u32::try_from(at).ok()
    };
    from_fn(|place| from_fn(|c| value(c).map_or(NOT_B64URL, |v| v << (18 - 6 * place))))
});

/// The bit no 24 bits of text set.
const NOT_B64URL: u32 = 1 << 31;

fn b64url_char(bits: u8) -> u8 {
    let at = usize::from(bits & 0x3f);
    B64URL_ALPHABET.get(at).copied().unwrap_or(b'A')
}

/// The 24 bits of a group of up to four characters, first character first.
fn b64url_group(values: &[[u32; 256]; 4], group: &[u8]) -> u32 {
    group.iter().zip(values).fold(0, |bits, (c, values)| {
        bits | values.get(usize::from(*c)).copied().unwrap_or(NOT_B64URL)
    })
}

/// The length of `len` bytes as unpadded base64.
const fn b64url_len(len: usize) -> usize {
    len / 3 * 4 + (len % 3 * 4).div_ceil(3)
}

/// The length of the bytes `len` characters of unpadded base64 stand for.
const fn b64url_bytes(len: usize) -> usize {
    len / 4 * 3 + len % 4 * 3 / 4
}

/// Write `data` as unpadded base64 to `out`, [`b64url_len`] bytes long.
fn base64url_into(data: &[u8], out: &mut [u8]) {
    let (from, to) = (data.chunks_exact(3), out.chunks_exact_mut(4));
    let last = from.remainder();
    let mut at = 0;
    for (three, four) in from.zip(to) {
        if let ([a, b, c], [w, x, y, z]) = (three, four) {
            *w = b64url_char(a >> 2);
            *x = b64url_char((a << 4) | (b >> 4));
            *y = b64url_char((b << 2) | (c >> 6));
            *z = b64url_char(*c);
        }
        at += 4;
    }
    match (last, out.get_mut(at..)) {
        ([a], Some([w, x])) => {
            *w = b64url_char(a >> 2);
            *x = b64url_char(a << 4);
        }
        ([a, b], Some([w, x, y])) => {
            *w = b64url_char(a >> 2);
            *x = b64url_char((a << 4) | (b >> 4));
            *y = b64url_char(b << 2);
        }
        _ => {}
    }
}

#[cfg(any(test, feature = "testing"))]
fn base64url_encode(data: &[u8]) -> String {
    let mut out = vec![0; b64url_len(data.len())];
    base64url_into(data, &mut out);
    out.into_iter().map(char::from).collect()
}

/// Read unpadded base64 into `out`, [`b64url_bytes`] bytes long. `false` for
/// a character outside the alphabet, a length no bytes have, or unused bits
/// that are not zero.
fn base64url_from(text: &[u8], out: &mut [u8]) -> bool {
    let (from, to) = (text.chunks_exact(4), out.chunks_exact_mut(3));
    let last = from.remainder();
    let values = &*B64URL_VALUES;
    // The top bit stays here when any character was not of the alphabet.
    let mut seen = 0;
    let mut at = 0;
    for (four, three) in from.zip(to) {
        let bits = b64url_group(values, four);
        seen |= bits;
        let [_, bytes @ ..] = bits.to_be_bytes();
        three.copy_from_slice(&bytes);
        at += 3;
    }
    let bits = b64url_group(values, last);
    let [_, a, b, c] = bits.to_be_bytes();
    // What the last characters say past the last byte is zero.
    let spare = match (last.len(), out.get_mut(at..)) {
        (0, Some([])) => 0,
        (2, Some([x])) => {
            *x = a;
            b | c
        }
        (3, Some([x, y])) => {
            (*x, *y) = (a, b);
            c
        }
        _ => return false,
    };
    (seen | bits) & NOT_B64URL == 0 && spare == 0
}

#[cfg(test)]
fn base64url_decode(s: &str) -> Result<Vec<u8>, Bof1Error> {
    let mut out = vec![0; b64url_bytes(s.len())];
    if !base64url_from(s.as_bytes(), &mut out) {
        return Err(Bof1Error::TextFormat("bad base64url"));
    }
    Ok(out)
}

fn parse_strict_u64(s: &str) -> Result<u64, Bof1Error> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return Err(Bof1Error::TextFormat("non-canonical integer"));
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Bof1Error::TextFormat("invalid integer"));
    }
    s.parse::<u64>()
        .map_err(|_| Bof1Error::TextFormat("integer overflow"))
}

fn parse_strict_u16(s: &str) -> Result<u16, Bof1Error> {
    let v = parse_strict_u64(s)?;
    u16::try_from(v).map_err(|_| Bof1Error::TextFormat("u16 overflow"))
}

fn decode_strict_lower_hex32(s: &str) -> Result<[u8; 32], Bof1Error> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Bof1Error::TextFormat("expected 64 lowercase hex chars"));
    }
    let bytes = hex::decode(s).map_err(|_| Bof1Error::TextFormat("hex"))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meter() -> Meter {
        Meter::for_object(1 << 20)
    }

    #[test]
    fn bud_text_format_round_trips() {
        let content = b"canonical text representation round-trip".repeat(90);
        let obj = Object::raw_public(&content);
        let text = obj.encode_text().unwrap();
        assert!(text.starts_with("BUD-OBJECT 1\nprofile 0 codec 0 dictionary 0\n"));
        assert!(text.contains("\nsegment 0 k=2 root="));
        assert!(!text.contains("derived"));
        assert!(!text.contains("second "));

        let parsed = Object::decode_text(&text, &mut meter()).unwrap();
        assert_eq!(parsed.encode().unwrap(), obj.encode().unwrap());

        // Zero-byte content also enters a valid BOF-1 object and round-trips through text.
        let empty = Object::raw_public(b"");
        let empty_text = empty.encode_text().unwrap();
        assert_eq!(
            Object::decode_text(&empty_text, &mut meter())
                .unwrap()
                .encode()
                .unwrap(),
            empty.encode().unwrap()
        );

        // Any single changed character is refused: the commitment, a root,
        // a symbol, a header digit.
        for at in [text.len() - 2, text.find("root=").unwrap() + 7, 70, 20] {
            let mut bad = text.clone().into_bytes();
            bad[at] = if bad[at] == b'1' { b'2' } else { b'1' };
            let bad_str = String::from_utf8(bad).unwrap();
            assert!(Object::decode_text(&bad_str, &mut meter()).is_err(), "{at}");
        }
        // Nor does a text with a line folded differently parse.
        let folded = text.replacen("\n", "\n\n", 3);
        assert!(Object::decode_text(&folded, &mut meter()).is_err());
    }

    #[test]
    fn base64url_is_the_standard_one_and_has_one_form() {
        for (bytes, text) in [
            (&b""[..], ""),
            (b"n", "bg"),
            (b"no", "bm8"),
            (b"nod", "bm9k"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xfe], "-__-"),
        ] {
            assert_eq!(base64url_encode(bytes), text);
            assert_eq!(base64url_decode(text).unwrap(), bytes);
        }
        // Not of the alphabet, a length no bytes have, unused bits set.
        for bad in [
            "Zm9+", "Zm9/", "Zg==", "Zm9vA", "A", "Zh", "Zm9", "Z\u{e9}g",
        ] {
            assert!(base64url_decode(bad).is_err(), "{bad}");
        }
        for len in 0..200usize {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 89 % 256) as u8).collect();
            let text = base64url_encode(&bytes);
            assert_eq!(
                (text.len(), b64url_bytes(text.len())),
                (b64url_len(len), len)
            );
            assert_eq!(base64url_decode(&text).unwrap(), bytes);
        }
    }

    #[test]
    fn the_text_of_a_mebibyte_is_a_third_larger_and_no_more() {
        let content: Vec<u8> = (0u64..32_768)
            .flat_map(|i| crate::hash::hash_fields_bytes(&[b"TEXT_V2", &i.to_le_bytes()]))
            .collect();
        let obj = Object::raw_public(&content);
        let bin = obj.encode().unwrap().len();
        let text = obj.encode_text().unwrap();
        // Base64 is 4/3; headers, segment lines and line ends add under
        // a tenth of a percent.
        assert!(
            text.len() * 10_000 < bin * 13_345,
            "{} text bytes for {bin} object bytes",
            text.len()
        );
        // One line per symbol: P0 symbols are 2 911 bytes, written as
        // unpadded base64url.
        let line = base64url_encode(&[0u8; 2911]).len();
        let symbol_lines = text.lines().filter(|l| l.len() == line).count();
        assert!(symbol_lines >= 360);
        assert_eq!(
            Object::decode_text(&text, &mut Meter::for_object(4 << 20))
                .unwrap()
                .encode()
                .unwrap()
                .len(),
            bin
        );
    }

    fn streamed(object: &Object) -> String {
        let bin = object.encode().unwrap();
        let mut out = Vec::new();
        let commitment =
            write_text_stream(&mut bin.as_slice(), bin.len() as u64, &mut out).unwrap();
        assert_eq!(
            Some(commitment),
            super::super::segment::commit_object(&bin, &Profile::P0)
        );
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_text_length_is_known_before_the_text() {
        let sym = Profile::P0.symbol_size as usize;
        for len in [0usize, 1, 2, 3, sym - 1, sym, sym + 1, 3 * sym + 2, 40_000] {
            let content: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let object = Object::raw_public(&content);
            let bytes = object.encode().unwrap();
            let text = object.encode_text().unwrap();
            assert_eq!(
                text_len(&object.header, bytes.len() as u64),
                Some(text.len() as u64),
                "{len}"
            );
        }
    }

    #[test]
    fn the_streamed_text_is_the_whole_text_byte_for_byte() {
        let base = b"a base for the stream".repeat(50);
        let mut near = base.clone();
        near[7] ^= 1;
        let payload =
            bud_codec::encode_with_base(bud_codec::codecs::VERSION_DELTA, &near, &base).unwrap();
        let long: Vec<u8> = (0..Profile::P0.segment_bytes() + 5_000)
            .map(|i| (i * 7 % 251) as u8)
            .collect();
        for object in [
            Object::raw_public(b""),
            Object::raw_public(b"one short line"),
            Object::raw_public(&b"several symbols ".repeat(600)),
            Object::public_derived(bud_codec::codecs::VERSION_DELTA, payload, &near, &base)
                .unwrap(),
            Object::raw_public(&long),
        ] {
            let whole = object.encode_text().unwrap();
            assert_eq!(streamed(&object), whole);
            let mut bytes = Vec::new();
            let read = read_text_stream(
                whole.as_bytes(),
                &mut bytes,
                &mut Meter::for_object(64 << 20),
            )
            .unwrap();
            assert_eq!(bytes, object.encode().unwrap());
            assert_eq!(read.object_len, bytes.len() as u64);
            assert_eq!(read.header, object.header);
        }
    }

    /// Whether both readers agree on `text`: both refuse it, or both
    /// accept it as the same object.
    fn agree(text: &str) -> bool {
        let whole = Object::decode_text(text, &mut Meter::for_object(1 << 22));
        let mut bytes = Vec::new();
        let stream = read_text_stream(text.as_bytes(), &mut bytes, &mut Meter::for_object(1 << 22));
        match (whole, stream) {
            (Ok(o), Ok(_)) => o.encode().unwrap() == bytes,
            (Err(_), Err(_)) => true,
            _ => false,
        }
    }

    #[test]
    fn the_streaming_reader_refuses_what_the_whole_reader_refuses() {
        let text = Object::raw_public(&b"refused alike ".repeat(500))
            .encode_text()
            .unwrap();
        assert!(agree(&text));
        let bytes = text.as_bytes();
        // Every byte of the header and segment lines, and a spread of the
        // symbol lines, each turned into characters of every class.
        for at in (0..bytes.len()).filter(|i| *i < 400 || i % 13 == 0 || *i + 100 > bytes.len()) {
            for c in *b"A0\n =g" {
                if bytes[at] == c {
                    continue;
                }
                let mut bad = bytes.to_vec();
                bad[at] = c;
                let bad = String::from_utf8(bad).unwrap();
                assert!(agree(&bad), "byte {at} to {c}");
            }
        }
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        for at in 0..lines.len() {
            let mut cut = lines.clone();
            cut.remove(at);
            assert!(agree(&cut.concat()), "line {at} removed");
            let mut twice = lines.clone();
            twice.insert(at, lines[at]);
            assert!(agree(&twice.concat()), "line {at} twice");
        }
        // Without its first line the text is refused by both readers.
        let headless = lines[1..].concat();
        assert!(Object::decode_text(&headless, &mut Meter::for_object(1 << 22)).is_err());
        let mut sink = Vec::new();
        assert!(read_text_stream(
            headless.as_bytes(),
            &mut sink,
            &mut Meter::for_object(1 << 22)
        )
        .is_err());
        for tail in ["", "\n", "x\n", "end"] {
            assert!(agree(&format!("{text}{tail}")));
            assert!(agree(&text[..text.len() - 1]));
        }
    }

    #[test]
    fn a_derivative_text_names_its_base() {
        let base = b"the base content a derivative stands on".repeat(40);
        let mut content = base.clone();
        content[100] ^= 1;
        let payload =
            bud_codec::encode_with_base(bud_codec::codecs::VERSION_DELTA, &content, &base).unwrap();
        let obj =
            Object::public_derived(bud_codec::codecs::VERSION_DELTA, payload, &content, &base)
                .unwrap();
        let text = obj.encode_text().unwrap();
        let base_digest = super::super::content_id::ContentId::public(&base).digest;
        assert!(text.contains(&format!("\nbase {}\n", hex::encode(base_digest))));
        let back = Object::decode_text(&text, &mut meter()).unwrap();
        assert_eq!(back.public_content_with_base(&base).unwrap(), content);
    }
}
