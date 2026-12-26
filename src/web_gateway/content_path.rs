//! The plain content door: `GET /bud/<commitment>`.
//!
//! A B.U.D. object is content-addressed, so its HTTP face is the simplest
//! a cache can meet: the commitment is the path and the `ETag`, the body
//! never changes, and every response is marked immutable. A CDN in front of
//! the gateway works without configuration. Range requests let a player
//! seek in a large object without the gateway holding a session.
//!
//! Pure: a path, a header, a length in; a decision out. The gateway binary
//! fetches the bytes (checked against the object's public content id, like
//! every other response it serves) and applies these answers.

use crate::bud::registry::ObjectKey;

/// The path prefix of the content door.
const BUD_PATH_PREFIX: &str = "/bud/";

/// The commitment a `/bud/<commitment>` path names: 64 hex digits, an
/// optional `0x`, and nothing after them.
#[must_use]
pub fn parse_bud_path(path: &str) -> Option<ObjectKey> {
    let rest = path.strip_prefix(BUD_PATH_PREFIX)?;
    let hex_part = rest.strip_prefix("0x").unwrap_or(rest);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut key).ok()?;
    if key == [0u8; 32] {
        return None;
    }
    Some(key)
}

/// The scheme of a B.U.D. link: `bud://<commitment>` names an object,
/// `bud://<name>.bud/<path>` a site.
const BUD_SCHEME: &str = "bud://";

/// The link door: `GET /open?uri=<bud link>`. A page that cannot know
/// whether a native app is installed links here (or registers it for
/// `web+bud:` with `navigator.registerProtocolHandler`), and the gateway
/// redirects to the HTTP form of the link: a `bud://` link falls back to
/// the gateway when no app takes it.
pub const OPEN_PATH: &str = "/open";

/// Where a `bud://` link falls back to on a gateway serving `suffix`:
/// `/bud/<commitment>` for an object, `https://<label>.<suffix>/<path>` for
/// a site. A browser hands a registered link over as `web+bud:` (often
/// percent-encoded), which reads the same. `None` for anything else.
#[must_use]
pub(crate) fn fallback_location(link: &str, suffix: &str) -> Option<String> {
    let link = link.trim();
    let rest = link
        .strip_prefix(BUD_SCHEME)
        .or_else(|| link.strip_prefix("web+bud://"))
        .or_else(|| link.strip_prefix("web+bud:"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, path),
        None => (rest, ""),
    };
    if path.contains("..") || path.contains('\\') || path.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    if let Some(commitment) = parse_bud_path(&format!("{BUD_PATH_PREFIX}{authority}")) {
        return path
            .is_empty()
            .then(|| format!("{BUD_PATH_PREFIX}{}", hex::encode(commitment)));
    }
    let name = authority.to_ascii_lowercase();
    let label = name.strip_suffix(".bud")?;
    if !crate::bns::registry::BnsRegistry::is_valid_name(&name) || suffix.is_empty() {
        return None;
    }
    Some(format!(
        "https://{label}.{}/{}",
        suffix.trim_matches('.').to_ascii_lowercase(),
        header_path(path)
    ))
}

/// `path` as a `Location` header may carry it: a header takes no byte outside
/// printable ASCII, so a link with a space or a letter beyond ASCII would
/// answer a redirect that names no target. Escapes the link already has stand.
fn header_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_graphic() {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The redirect target of an `/open` request: the `uri` query value,
/// percent-decoded, through `fallback_location`.
#[must_use]
pub fn open_redirect(query: Option<&str>, suffix: &str) -> Option<String> {
    let raw = query?
        .split('&')
        .find_map(|pair| pair.strip_prefix("uri="))?;
    let mut bytes = Vec::with_capacity(raw.len());
    let mut iter = raw.bytes();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let hi = iter.next()?;
            let lo = iter.next()?;
            let pair = [hi, lo];
            let hex = std::str::from_utf8(&pair).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
        } else {
            bytes.push(b);
        }
    }
    let link = String::from_utf8(bytes).ok()?;
    fallback_location(&link, suffix)
}

/// The strong `ETag` of a commitment: the commitment itself, quoted.
#[must_use]
pub fn etag(commitment: &ObjectKey) -> String {
    format!("\"{}\"", hex::encode(commitment))
}

/// Whether an `If-None-Match` header already names `etag`: the client's
/// copy is the object, and the answer is `304 Not Modified`.
#[must_use]
pub fn not_modified(if_none_match: Option<&str>, etag: &str) -> bool {
    let Some(header) = if_none_match else {
        return false;
    };
    header.split(',').map(str::trim).any(|tag| {
        tag == "*" || tag == etag || tag.strip_prefix("W/").is_some_and(|weak| weak == etag)
    })
}

/// What a `Range` header asks of an object of known length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// The whole object (no header, or one this door does not narrow:
    /// several ranges, another unit, a malformed value).
    Full,
    /// The bytes `start..=end`.
    Partial {
        /// The first byte.
        start: u64,
        /// The last byte, inclusive.
        end: u64,
    },
    /// A range that starts past the end: `416 Range Not Satisfiable`.
    Unsatisfiable,
}

impl ByteRange {
    /// The byte slice of `body` this range selects.
    #[must_use]
    pub fn slice<'a>(&self, body: &'a [u8]) -> &'a [u8] {
        match *self {
            Self::Full | Self::Unsatisfiable => body,
            Self::Partial { start, end } => {
                let start = usize::try_from(start).unwrap_or(usize::MAX).min(body.len());
                let end = usize::try_from(end)
                    .unwrap_or(usize::MAX)
                    .saturating_add(1)
                    .min(body.len());
                body.get(start..end.max(start)).unwrap_or_default()
            }
        }
    }
}

/// Read a `Range` header against an object of `len` bytes. One range only:
/// `bytes=a-b`, `bytes=a-` and `bytes=-n`. Anything else is served whole,
/// which RFC 9110 allows.
#[must_use]
pub fn parse_range(header: Option<&str>, len: u64) -> ByteRange {
    let Some(value) = header.map(str::trim) else {
        return ByteRange::Full;
    };
    let Some(spec) = value.strip_prefix("bytes=") else {
        return ByteRange::Full;
    };
    if spec.contains(',') {
        return ByteRange::Full;
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return ByteRange::Full;
    };
    let parse = |s: &str| -> Option<u64> {
        let s = s.trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    match (first.trim().is_empty(), last.trim().is_empty()) {
        // bytes=-n: the last n bytes.
        (true, false) => {
            let Some(n) = parse(last) else {
                return ByteRange::Full;
            };
            if n == 0 || len == 0 {
                return ByteRange::Unsatisfiable;
            }
            let n = n.min(len);
            ByteRange::Partial {
                start: len - n,
                end: len - 1,
            }
        }
        // bytes=a-: from a to the end.
        (false, true) => {
            let Some(start) = parse(first) else {
                return ByteRange::Full;
            };
            if start >= len {
                return ByteRange::Unsatisfiable;
            }
            ByteRange::Partial {
                start,
                end: len - 1,
            }
        }
        (false, false) => {
            let (Some(start), Some(end)) = (parse(first), parse(last)) else {
                return ByteRange::Full;
            };
            if end < start {
                return ByteRange::Full;
            }
            if start >= len {
                return ByteRange::Unsatisfiable;
            }
            ByteRange::Partial {
                start,
                end: end.min(len - 1),
            }
        }
        (true, true) => ByteRange::Full,
    }
}

/// The headers the content door adds to the content headers: the `ETag`,
/// `Accept-Ranges`, and `Content-Range` for a partial or refused range.
#[must_use]
pub fn range_headers(commitment: &ObjectKey, range: ByteRange, len: u64) -> Vec<(String, String)> {
    let mut headers = vec![
        ("ETag".to_string(), etag(commitment)),
        ("Accept-Ranges".to_string(), "bytes".to_string()),
    ];
    match range {
        ByteRange::Full => {}
        ByteRange::Partial { start, end } => {
            headers.push((
                "Content-Range".to_string(),
                format!("bytes {start}-{end}/{len}"),
            ));
        }
        ByteRange::Unsatisfiable => {
            headers.push(("Content-Range".to_string(), format!("bytes */{len}")));
        }
    }
    headers
}

/// The smallest whole answer worth compressing.
const GZIP_MIN_BYTES: usize = 256;

/// The strong `ETag` of the gzip-coded answer: a content coding is another
/// representation of the same bytes, so it carries its own tag.
#[must_use]
pub fn gzip_etag(commitment: &ObjectKey) -> String {
    format!("\"{}-gzip\"", hex::encode(commitment))
}

/// Whether an `Accept-Encoding` header takes gzip: `gzip`, `x-gzip` or
/// `*`, unless its weight is zero.
#[must_use]
pub fn accepts_gzip(accept_encoding: Option<&str>) -> bool {
    accept_encoding.is_some_and(|header| {
        header.split(',').any(|item| {
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim();
            let named = ["gzip", "x-gzip", "*"]
                .iter()
                .any(|c| coding.eq_ignore_ascii_case(c));
            let refused = parts.any(|p| {
                p.trim()
                    .strip_prefix("q=")
                    .is_some_and(|q| !q.is_empty() && q.bytes().all(|b| b == b'0' || b == b'.'))
            });
            named && !refused
        })
    })
}

/// A whole answer gzip-coded, when that makes it smaller: text, JSON and
/// an object's text form shrink by most of what their alphabet costs;
/// content that is already compressed does not, and goes out as it is.
#[must_use]
pub fn gzip_body(body: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write as _;
    if body.len() < GZIP_MIN_BYTES {
        return None;
    }
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::with_capacity(body.len() / 2),
        flate2::Compression::default(),
    );
    encoder.write_all(body).ok()?;
    let out = encoder.finish().ok()?;
    (out.len() < body.len()).then_some(out)
}

/// The status a range answers with.
#[must_use]
pub const fn range_status(range: ByteRange) -> u16 {
    match range {
        ByteRange::Full => 200,
        ByteRange::Partial { .. } => 206,
        ByteRange::Unsatisfiable => 416,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bud_link_falls_back_to_the_gateway() {
        let c = "ab".repeat(32);
        assert_eq!(
            fallback_location(&format!("bud://{c}"), "budlum.xyz"),
            Some(format!("/bud/{c}"))
        );
        assert_eq!(
            fallback_location(&format!("web+bud://0x{c}"), "budlum.xyz"),
            Some(format!("/bud/{c}"))
        );
        assert_eq!(
            fallback_location("bud://Ayaz.bud/blog/post.html", "budlum.xyz"),
            Some("https://ayaz.budlum.xyz/blog/post.html".to_string())
        );
        assert_eq!(
            open_redirect(Some(&format!("uri=bud%3A%2F%2F{c}")), "budlum.xyz"),
            Some(format!("/bud/{c}"))
        );
        // Not a link, a path out of the site, a path on an object, a bad name.
        assert_eq!(fallback_location("https://example.com", "budlum.xyz"), None);
        assert_eq!(fallback_location("bud://ayaz.bud/../x", "budlum.xyz"), None);
        assert_eq!(
            fallback_location(&format!("bud://{c}/x"), "budlum.xyz"),
            None
        );
        assert_eq!(fallback_location("bud://NO NAME.bud", "budlum.xyz"), None);
        assert_eq!(open_redirect(Some("uri=%zz"), "budlum.xyz"), None);
        // A page name beyond ASCII still names its target in the header, and
        // a line break never reaches one.
        assert_eq!(
            open_redirect(
                Some("uri=bud%3A%2F%2Fayaz.bud%2Fcaf%C3%A9%20a%2520b.html"),
                "budlum.xyz"
            )
            .as_deref(),
            Some("https://ayaz.budlum.xyz/caf%C3%A9%20a%20b.html"),
        );
        assert_eq!(
            open_redirect(
                Some("uri=bud%3A%2F%2Fayaz.bud%2Fx%0D%0ASet-Cookie:a"),
                "budlum.xyz"
            ),
            None
        );
        assert_eq!(open_redirect(None, "budlum.xyz"), None);
    }

    #[test]
    fn the_path_names_one_nonzero_commitment_and_nothing_else() {
        let hex64 = "ab".repeat(32);
        assert_eq!(parse_bud_path(&format!("/bud/{hex64}")), Some([0xab; 32]));
        assert_eq!(parse_bud_path(&format!("/bud/0x{hex64}")), Some([0xab; 32]));
        assert!(parse_bud_path(&format!("/bud/{hex64}/x")).is_none());
        assert!(parse_bud_path(&format!("/bud/{}", "ab".repeat(31))).is_none());
        assert!(parse_bud_path(&format!("/bud/{}", "00".repeat(32))).is_none());
        assert!(parse_bud_path(&format!("/site/{hex64}")).is_none());
        assert!(parse_bud_path(&format!("/bud/{}zz", "ab".repeat(31))).is_none());
    }

    #[test]
    fn a_whole_text_answer_is_gzip_coded_for_a_client_that_takes_it() {
        assert!(accepts_gzip(Some("gzip, deflate, br")));
        assert!(accepts_gzip(Some("br;q=1.0, GZIP;q=0.5")));
        assert!(accepts_gzip(Some("*")));
        assert!(!accepts_gzip(Some("gzip;q=0")));
        assert!(!accepts_gzip(Some("gzip;q=0.000, br")));
        assert!(!accepts_gzip(Some("identity")));
        assert!(!accepts_gzip(None));
        // An object's text form: base64 lines shrink back toward the bytes.
        let object = crate::bud::bof1::Object::raw_public(&b"a line of plain text\n".repeat(400));
        let text = object.encode_text().unwrap();
        let coded = gzip_body(text.as_bytes()).unwrap();
        assert!(coded.len() * 4 < text.len());
        let mut back = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&coded[..]), &mut back)
            .unwrap();
        assert_eq!(back, text.as_bytes());
        // Small or incompressible answers go out as they are.
        assert!(gzip_body(b"short").is_none());
        let noise: Vec<u8> = (0u64..64)
            .flat_map(|i| crate::core::hash::hash_fields_bytes(&[b"noise", &i.to_le_bytes()]))
            .collect();
        assert!(gzip_body(&noise).is_none());
        assert_ne!(gzip_etag(&[1u8; 32]), etag(&[1u8; 32]));
    }

    #[test]
    fn the_etag_is_the_commitment_and_a_matching_copy_is_not_modified() {
        let tag = etag(&[1u8; 32]);
        assert_eq!(tag, format!("\"{}\"", "01".repeat(32)));
        assert!(not_modified(Some(&tag), &tag));
        assert!(not_modified(Some(&format!("\"x\", {tag}")), &tag));
        assert!(not_modified(Some(&format!("W/{tag}")), &tag));
        assert!(not_modified(Some("*"), &tag));
        assert!(!not_modified(Some("\"other\""), &tag));
        assert!(!not_modified(None, &tag));
    }

    #[test]
    fn ranges_select_bytes_and_refuse_only_what_starts_past_the_end() {
        assert_eq!(parse_range(None, 10), ByteRange::Full);
        assert_eq!(
            parse_range(Some("bytes=2-4"), 10),
            ByteRange::Partial { start: 2, end: 4 }
        );
        assert_eq!(
            parse_range(Some("bytes=7-"), 10),
            ByteRange::Partial { start: 7, end: 9 }
        );
        assert_eq!(
            parse_range(Some("bytes=-3"), 10),
            ByteRange::Partial { start: 7, end: 9 }
        );
        assert_eq!(
            parse_range(Some("bytes=-30"), 10),
            ByteRange::Partial { start: 0, end: 9 }
        );
        assert_eq!(
            parse_range(Some("bytes=5-100"), 10),
            ByteRange::Partial { start: 5, end: 9 }
        );
        assert_eq!(parse_range(Some("bytes=10-"), 10), ByteRange::Unsatisfiable);
        assert!(
            !matches!(
                parse_range(Some("bytes=10-"), 10),
                ByteRange::Partial { .. } | ByteRange::Full
            ),
            "a range that starts past the end is refused, never served"
        );
        assert_eq!(parse_range(Some("bytes=0-1,4-5"), 10), ByteRange::Full);
        assert_eq!(parse_range(Some("items=0-1"), 10), ByteRange::Full);
        assert_eq!(parse_range(Some("bytes=4-2"), 10), ByteRange::Full);
        let body = b"0123456789";
        assert_eq!(ByteRange::Partial { start: 2, end: 4 }.slice(body), b"234");
        assert_eq!(ByteRange::Full.slice(body), body);
        assert_eq!(range_status(ByteRange::Partial { start: 0, end: 0 }), 206);
        let headers = range_headers(&[1u8; 32], ByteRange::Partial { start: 2, end: 4 }, 10);
        assert!(headers.contains(&("Content-Range".into(), "bytes 2-4/10".into())));
        let refused = range_headers(&[1u8; 32], ByteRange::Unsatisfiable, 10);
        assert!(refused.contains(&("Content-Range".into(), "bytes */10".into())));
    }
}
