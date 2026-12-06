//! The S3-compatible face of B.U.D.
//!
//! An S3 client (an SDK, `aws s3`, a backup tool) talks to `bud storage s3`,
//! which runs on the user's own machine beside the wallet. `PUT` and `GET`
//! object calls become a B.U.D. upload and view; the bucket name is the
//! wallet's BNS name, and the object key is the catalog name under it
//! (`<bucket>/<key>`). Sealing happens in the client library the face runs
//! in, with the wallet's own keys, never in a shared service: no gateway
//! ever holds the plaintext or a content key.
//!
//! This module is the protocol half and holds no I/O: it parses a request
//! line into an [`S3Op`], names the catalog entry, and writes the XML bodies
//! S3 clients read. The listener lives in the `bud` binary.

use crate::bns::registry::BnsRegistry;

/// The largest object one `PUT` takes. A larger file goes through
/// `bud storage put`, which streams from disk.
pub const MAX_PUT_BYTES: u64 = 1 << 30;

/// The longest object key the face accepts, in bytes (the S3 limit).
const MAX_KEY_BYTES: usize = 1024;

/// One S3 call the face serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3Op {
    /// `PUT /<bucket>/<key>`: upload the body.
    Put {
        /// The BNS name.
        bucket: String,
        /// The object key.
        key: String,
    },
    /// `GET /<bucket>/<key>`: view the object.
    Get {
        /// The BNS name.
        bucket: String,
        /// The object key.
        key: String,
    },
    /// `HEAD /<bucket>/<key>`: the object's headers.
    Head {
        /// The BNS name.
        bucket: String,
        /// The object key.
        key: String,
    },
    /// `GET /<bucket>` (`ListObjectsV2`): the keys under the bucket.
    List {
        /// The BNS name.
        bucket: String,
        /// Only keys starting with this.
        prefix: String,
    },
}

/// A refused call, as the S3 error body names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Error {
    /// The HTTP status.
    pub status: u16,
    /// The S3 error code (`NoSuchBucket`, `MethodNotAllowed`, ...).
    pub code: &'static str,
    /// A sentence for the operator.
    pub message: String,
}

impl S3Error {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    /// The S3 XML error body.
    #[must_use]
    pub fn xml(&self) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message></Error>\n",
            self.code,
            escape(&self.message)
        )
    }
}

/// `%XX` decoding of a path segment or query value.
fn percent_decode(raw: &str) -> Result<String, S3Error> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| S3Error::new(400, "InvalidURI", "a bad percent escape"))?;
            out.push(hex);
            i += 3;
        } else {
            out.push(if b == b'+' { b' ' } else { b });
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| S3Error::new(400, "InvalidURI", "the path is not UTF-8"))
}

/// Parse a request's method and target (`/<bucket>/<key>?<query>`,
/// path-style addressing) into the call it names.
///
/// # Errors
///
/// A bucket that is not a BNS name, an empty or overlong key, a key with a
/// `..` segment, or a method the face does not serve.
pub fn parse_request(method: &str, target: &str) -> Result<S3Op, S3Error> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = path
        .strip_prefix('/')
        .ok_or_else(|| S3Error::new(400, "InvalidURI", "a path-style request starts with /"))?;
    let (bucket_raw, key_raw) = path.split_once('/').unwrap_or((path, ""));
    let bucket = percent_decode(bucket_raw)?;
    if !BnsRegistry::is_valid_name(&bucket) {
        return Err(S3Error::new(
            400,
            "InvalidBucketName",
            format!("the bucket `{bucket}` is not a BNS name (name.bud)"),
        ));
    }
    let key = percent_decode(key_raw)?;
    if key.is_empty() {
        if method != "GET" {
            return Err(S3Error::new(
                405,
                "MethodNotAllowed",
                "a bucket takes GET (list) only",
            ));
        }
        let mut prefix = String::new();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            if let Some(value) = pair.strip_prefix("prefix=") {
                prefix = percent_decode(value)?;
            }
        }
        return Ok(S3Op::List { bucket, prefix });
    }
    if key.len() > MAX_KEY_BYTES || key.split('/').any(|seg| seg == "..") {
        return Err(S3Error::new(
            400,
            "KeyTooLongError",
            "the key is over 1024 bytes or has a `..` segment",
        ));
    }
    match method {
        "PUT" => Ok(S3Op::Put { bucket, key }),
        "GET" => Ok(S3Op::Get { bucket, key }),
        "HEAD" => Ok(S3Op::Head { bucket, key }),
        "DELETE" => Err(S3Error::new(
            405,
            "MethodNotAllowed",
            "deleting burns the object's NFT: use `bud storage delete`",
        )),
        other => Err(S3Error::new(
            405,
            "MethodNotAllowed",
            format!("the face serves PUT, GET and HEAD, not {other}"),
        )),
    }
}

/// The wallet catalog name an object of `bucket` and `key` is listed under.
#[must_use]
pub fn catalog_name(bucket: &str, key: &str) -> String {
    format!("{bucket}/{key}")
}

/// The key of a catalog name under `bucket`, `None` for a name outside it.
#[must_use]
pub fn key_of<'a>(bucket: &str, catalog_name: &'a str) -> Option<&'a str> {
    catalog_name
        .strip_prefix(bucket)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|key| !key.is_empty())
}

/// One listed object: its key, size in bytes and commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedObject {
    /// The object key.
    pub key: String,
    /// The content length.
    pub size: u64,
    /// The object commitment (the `ETag`).
    pub commitment: [u8; 32],
}

/// The `ListObjectsV2` body for `objects` under `bucket`.
#[must_use]
pub fn list_objects_xml(bucket: &str, prefix: &str, objects: &[ListedObject]) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
    out.push_str(&format!(
        "<Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><IsTruncated>false</IsTruncated>",
        escape(bucket),
        escape(prefix),
        objects.len()
    ));
    for object in objects {
        out.push_str(&format!(
            "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"{}\"</ETag></Contents>",
            escape(&object.key),
            object.size,
            hex::encode(object.commitment)
        ));
    }
    out.push_str("</ListBucketResult>\n");
    out
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_calls_map_to_the_wallet_catalog() {
        assert_eq!(
            parse_request("PUT", "/ayaz.bud/photos/cat%20one.jpg"),
            Ok(S3Op::Put {
                bucket: "ayaz.bud".into(),
                key: "photos/cat one.jpg".into()
            })
        );
        assert_eq!(
            parse_request("GET", "/ayaz.bud/a.txt?x-id=GetObject"),
            Ok(S3Op::Get {
                bucket: "ayaz.bud".into(),
                key: "a.txt".into()
            })
        );
        assert_eq!(
            parse_request("GET", "/ayaz.bud?list-type=2&prefix=photos%2F"),
            Ok(S3Op::List {
                bucket: "ayaz.bud".into(),
                prefix: "photos/".into()
            })
        );
        assert_eq!(catalog_name("ayaz.bud", "a.txt"), "ayaz.bud/a.txt");
        assert_eq!(key_of("ayaz.bud", "ayaz.bud/a.txt"), Some("a.txt"));
        assert_eq!(key_of("ayaz.bud", "other.bud/a.txt"), None);
    }

    #[test]
    fn the_face_refuses_what_it_does_not_serve() {
        assert_eq!(
            parse_request("GET", "/NotAName/a").unwrap_err().code,
            "InvalidBucketName"
        );
        assert_eq!(
            parse_request("DELETE", "/ayaz.bud/a").unwrap_err().status,
            405
        );
        assert_eq!(
            parse_request("PUT", "/ayaz.bud/../etc").unwrap_err().code,
            "KeyTooLongError"
        );
        assert_eq!(parse_request("PUT", "/ayaz.bud").unwrap_err().status, 405);
        assert!(parse_request("GET", "/ayaz.bud/%zz").is_err());
    }

    #[test]
    fn listings_and_errors_are_escaped_xml() {
        let body = list_objects_xml(
            "ayaz.bud",
            "",
            &[ListedObject {
                key: "a<b>.txt".into(),
                size: 5,
                commitment: [0xAB; 32],
            }],
        );
        assert!(body.contains("<Key>a&lt;b&gt;.txt</Key>"));
        assert!(body.contains("<KeyCount>1</KeyCount>"));
        assert!(body.contains(&format!("\"{}\"", "ab".repeat(32))));
        let err = S3Error::new(404, "NoSuchKey", "no <key>");
        assert!(err.xml().contains("<Code>NoSuchKey</Code>"));
        assert!(err.xml().contains("no &lt;key&gt;"));
    }
}
