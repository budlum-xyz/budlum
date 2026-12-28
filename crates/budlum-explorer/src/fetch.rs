//! The fetcher layer: four targets, four different verification strengths.
//!
//! Each fetcher **declares its own verification strength**, and the address bar
//! shows exactly that.
//!
//! | target           | fetched over | verification             | in the bar      |
//! |------------------|--------------|--------------------------|-----------------|
//! | Budlum object    | B.U.D.       | SHA-256 of the bytes equals the content id | verified |
//! | IPFS CID         | IPFS         | hash equals the CID      | verified        |
//! | Arweave tx       | Arweave      | hash equals `data_root`  | verified        |
//! | HTTPS URL        | HTTP         | TLS only                 | transport only  |
//!
//! # Transport is not in this module
//!
//! The [`Transport`] trait is the seam, and the seam is deliberate:
//! verification logic that is bound to something touching a socket becomes
//! untestable, and a verifier that is not verified is not a verifier. In
//! production the transport is `budlum-core`'s `NodeClient` or an HTTP client;
//! in the tests it is a table.

use crate::arweave::{self, ArweaveVerdict};
use crate::cid::{self, CidVerdict};
use crate::content_id::ContentId;
use crate::evidence::{Claim, Evidence, Strength};

/// A target: the thing a name resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A B.U.D. public content id: the SHA-256 digest of the bytes.
    Bud(ContentId),
    /// An IPFS CID in string form; the fetcher parses it.
    Ipfs(String),
    /// An Arweave `data_root` or transaction id, 32 raw bytes.
    Arweave(Vec<u8>),
    /// An ordinary HTTPS address.
    Https(String),
}

impl Target {
    /// The **maximum** verification strength of this target, known before any
    /// byte arrives.
    ///
    /// An HTTPS target has no chance of being verified, and knowing that before
    /// fetching makes it possible to tell the user before they click.
    #[must_use]
    pub fn ceiling(&self) -> Strength {
        match self {
            Self::Bud(_) | Self::Ipfs(_) | Self::Arweave(_) => Strength::Verified,
            Self::Https(_) => Strength::TransportOnly,
        }
    }

    #[must_use]
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::Bud(_) => "bud",
            Self::Ipfs(_) => "ipfs",
            Self::Arweave(_) => "arweave",
            Self::Https(_) => "https",
        }
    }
}

/// Where the bytes come from. The network is not in this crate.
pub trait Transport {
    /// Fetch the target's bytes.
    ///
    /// # Errors
    ///
    /// A network error, content that is not found, or the size limit being
    /// exceeded. `max_bytes` is the most the caller will accept: a transport
    /// stops reading past it instead of buffering the whole body.
    fn fetch(&self, target: &Target, max_bytes: usize) -> Result<Vec<u8>, String>;
}

/// The result of a fetch: the bytes **and** how strongly they were verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    pub bytes: Vec<u8>,
    pub evidence: Evidence,
}

impl Fetched {
    /// May the bytes be displayed?
    #[must_use]
    pub fn is_displayable(&self) -> bool {
        self.evidence.is_displayable()
    }
}

/// The maximum size of a page.
///
/// It is the same as `budlum-core`'s `MAX_GATEWAY_CONTENT_BYTES`, 10 MiB. That
/// sameness is not a coincidence: both carry the same content, and two
/// different limits would open a gap in which one accepts what the other
/// refuses.
pub const MAX_CONTENT_BYTES: usize = 10 * 1024 * 1024;

/// Fetch a target and verify it.
///
/// Verification is **always** performed; when it fails, the bytes are still
/// returned but the `Evidence` becomes `Refused` and `is_displayable()` returns
/// false. Labelling the bytes rather than discarding them leaves the caller able
/// to show what was refused, so an error page can say "3 KB arrived, the hash
/// did not match".
fn validate_https_url(url: &str) -> Result<(), String> {
    let Some(head) = url.get(..8) else {
        return Err(format!(
            "Target::Https requires an https:// URL, got {url:?}"
        ));
    };
    if !head.eq_ignore_ascii_case("https://") {
        return Err(format!(
            "Target::Https requires an https:// URL, got {url:?}"
        ));
    }
    let rest = &url[8..];
    if rest.is_empty() || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("Target::Https URL is malformed: {url:?}"));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.starts_with(':')
    {
        return Err(format!("Target::Https URL has an invalid host: {url:?}"));
    }
    Ok(())
}

/// Fetch, check the size, verify the content, and write down the evidence.
///
/// # Errors
///
/// A transport error, a size overrun, or a target identifier that cannot be
/// parsed.
pub fn fetch_and_verify<T: Transport>(transport: &T, target: &Target) -> Result<Fetched, String> {
    if let Target::Https(url) = target {
        validate_https_url(url)?;
    }
    let bytes = transport.fetch(target, MAX_CONTENT_BYTES)?;
    if bytes.len() > MAX_CONTENT_BYTES {
        return Err(format!(
            "{} content is {} bytes; the limit is {MAX_CONTENT_BYTES}",
            target.scheme(),
            bytes.len()
        ));
    }

    let evidence = match target {
        Target::Bud(content_id) => {
            // A public content id is the digest of the bytes, so the bytes
            // verify on their own: no node and no manifest has to be trusted.
            let recomputed = ContentId::of(&bytes);
            if recomputed == *content_id {
                Evidence::new().with(Claim::new(
                    "bud-fetcher",
                    Strength::Verified,
                    "the SHA-256 digest of the bytes equals the content id",
                ))
            } else {
                Evidence::new().with(Claim::new(
                    "bud-fetcher",
                    Strength::Refused,
                    &format!("the bytes hash to {recomputed} but the content id is {content_id}"),
                ))
            }
        }
        Target::Ipfs(s) => {
            let parsed = cid::parse(s).map_err(|e| format!("the CID could not be parsed: {e}"))?;
            match cid::verify(&parsed, &bytes) {
                CidVerdict::Verified => Evidence::new().with(Claim::new(
                    "ipfs",
                    Strength::Verified,
                    "the sha2-256 digest of the bytes equals the CID",
                )),
                CidVerdict::DigestMismatch { expected, produced } => {
                    Evidence::new().with(Claim::new(
                        "ipfs",
                        Strength::Refused,
                        &format!("the digest is {produced}, the CID is {expected}"),
                    ))
                }
                CidVerdict::UnsupportedMultiblock => Evidence::new().with(Claim::new(
                    "ipfs",
                    Strength::RpcClaimOnly,
                    "dag-pb: this version does not walk a UnixFS DAG, so the bytes are unverified",
                )),
            }
        }
        Target::Arweave(root) => verify_arweave_target(root, &bytes),
        Target::Https(url) => Evidence::new().with(Claim::new(
            "https",
            Strength::TransportOnly,
            &format!("{url}: TLS says who sent it, not what was sent"),
        )),
    };

    Ok(Fetched { bytes, evidence })
}

/// A 32-byte Arweave value is a `data_root` or a transaction id, and the two
/// cannot be told apart by looking. Bytes that rebuild it are verified; bytes
/// that do not may still belong to a transaction of that id, whose header this
/// version does not verify, so they stay a claim.
fn verify_arweave_target(root: &[u8], bytes: &[u8]) -> Evidence {
    if root.len() != 32 {
        return Evidence::new().with(Claim::new(
            "arweave",
            Strength::Refused,
            "an Arweave data_root or transaction id is 32 bytes",
        ));
    }
    if root.iter().all(|&b| b == 0) {
        return Evidence::new().with(Claim::new(
            "arweave",
            Strength::Refused,
            "an all-zero 32-byte Arweave transaction id cannot name a real object",
        ));
    }
    match arweave::verify(root, bytes) {
        ArweaveVerdict::Verified => Evidence::new().with(Claim::new(
            "arweave",
            Strength::Verified,
            "the data_root derived from the bytes equals the one named",
        )),
        ArweaveVerdict::RootMismatch { produced, .. } => Evidence::new().with(Claim::new(
            "arweave",
            Strength::RpcClaimOnly,
            &format!(
                "the bytes have the data_root {produced}; without a verified transaction \
                 header they cannot be bound to the transaction id named"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Table {
        bytes: HashMap<String, Vec<u8>>,
    }

    impl Table {
        fn with(key: &str, bytes: &[u8]) -> Self {
            let mut m = HashMap::new();
            m.insert(key.to_string(), bytes.to_vec());
            Table { bytes: m }
        }
    }

    impl Transport for Table {
        fn fetch(&self, target: &Target, _max_bytes: usize) -> Result<Vec<u8>, String> {
            let key = match target {
                Target::Bud(id) => id.to_string(),
                Target::Ipfs(s) | Target::Https(s) => s.clone(),
                Target::Arweave(r) => hex::encode(r),
            };
            self.bytes
                .get(&key)
                .cloned()
                .ok_or_else(|| format!("{key} not found"))
        }
    }

    #[test]
    fn bud_content_that_hashes_correctly_is_verified() {
        let bytes = b"<html>ayaz</html>";
        let id = ContentId::of(bytes);
        let t = Table::with(&id.to_string(), bytes);
        let got = fetch_and_verify(&t, &Target::Bud(id)).unwrap();
        assert_eq!(got.evidence.weakest(), Strength::Verified);
        assert!(got.is_displayable());
    }

    #[test]
    fn the_transport_is_told_the_size_limit() {
        struct Probe(std::cell::Cell<usize>);
        impl Transport for Probe {
            fn fetch(&self, _target: &Target, max_bytes: usize) -> Result<Vec<u8>, String> {
                self.0.set(max_bytes);
                Ok(Vec::new())
            }
        }
        let probe = Probe(std::cell::Cell::new(0));
        let _ = fetch_and_verify(&probe, &Target::Https(String::from("https://x/y")));
        assert_eq!(probe.0.get(), MAX_CONTENT_BYTES);
    }

    #[test]
    fn bud_content_that_does_not_hash_is_refused_and_not_displayed() {
        let id = ContentId::of(b"expected");
        let t = Table::with(&id.to_string(), b"something else arrived");
        let got = fetch_and_verify(&t, &Target::Bud(id)).unwrap();
        assert_eq!(got.evidence.weakest(), Strength::Refused);
        assert!(!got.is_displayable());
        // The reason must carry the content identity, or the user cannot tell
        // what happened.
        assert!(got.evidence.badge().contains(&id.to_string()));
    }

    /// One flipped byte anywhere in the object changes its digest.
    #[test]
    fn a_single_flipped_byte_is_refused() {
        let bytes: Vec<u8> = (0u8..10).collect();
        let id = ContentId::of(&bytes);
        let mut bad = bytes.clone();
        bad[9] ^= 1;
        let t = Table::with(&id.to_string(), &bad);
        assert_eq!(
            fetch_and_verify(&t, &Target::Bud(id))
                .unwrap()
                .evidence
                .weakest(),
            Strength::Refused
        );
    }

    #[test]
    fn an_ipfs_raw_cid_is_verified_against_its_digest() {
        let s = "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq";
        let t = Table::with(s, b"hello");
        let got = fetch_and_verify(&t, &Target::Ipfs(s.to_string())).unwrap();
        assert_eq!(got.evidence.weakest(), Strength::Verified);
    }

    #[test]
    fn an_ipfs_dag_pb_cid_is_not_claimed_verified() {
        let s = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
        let t = Table::with(s, b"whatever");
        let got = fetch_and_verify(&t, &Target::Ipfs(s.to_string())).unwrap();
        assert_eq!(got.evidence.weakest(), Strength::RpcClaimOnly);
        assert!(got.is_displayable(), "it is not forbidden, it is labelled");
    }

    #[test]
    fn an_arweave_target_verifies_against_its_data_root() {
        let bytes = b"permaweb";
        let root = arweave::data_root(bytes);
        let t = Table::with(&hex::encode(root), bytes);
        let got = fetch_and_verify(&t, &Target::Arweave(root.to_vec())).unwrap();
        assert_eq!(got.evidence.weakest(), Strength::Verified);

        // No Arweave value has another length, so none of them is shown.
        let long = vec![0x42u8; 48];
        let t = Table::with(&hex::encode(&long), bytes);
        let got = fetch_and_verify(&t, &Target::Arweave(long)).unwrap();
        assert_eq!(got.evidence.weakest(), Strength::Refused);
    }

    #[test]
    fn https_is_transport_only_and_says_why() {
        let url = "https://example.com/";
        let t = Table::with(url, b"<html></html>");
        let got = fetch_and_verify(&t, &Target::Https(url.to_string())).unwrap();
        assert_eq!(got.evidence.weakest(), Strength::TransportOnly);
        assert!(got.evidence.badge().contains("TLS"));
    }

    #[test]
    fn the_ceiling_is_known_before_any_byte_arrives() {
        assert_eq!(
            Target::Https(String::from("https://x")).ceiling(),
            Strength::TransportOnly
        );
        assert_eq!(
            Target::Bud(ContentId::of(b"")).ceiling(),
            Strength::Verified
        );
    }

    #[test]
    fn oversized_content_is_refused_by_size_not_by_hash() {
        let big = vec![0u8; MAX_CONTENT_BYTES + 1];
        let id = ContentId::of(&big);
        let t = Table::with(&id.to_string(), &big);
        let err = fetch_and_verify(&t, &Target::Bud(id)).unwrap_err();
        assert!(err.contains("limit"), "{err}");
    }

    #[test]
    fn https_target_rejects_missing_or_wrong_scheme() {
        for bad in [
            "http://example.com/",
            "javascript:alert(1)",
            "example.com/",
            "https://",
            "https:///path",
            "https://example.com/a b",
        ] {
            let t = Table::with(bad, b"<html></html>");
            assert!(
                fetch_and_verify(&t, &Target::Https(bad.to_string())).is_err(),
                "{bad:?} must be rejected before transport fetch"
            );
        }
    }

    #[test]
    fn arweave_tx_id_32b_is_labelled_rpc_claim_only_not_refused() {
        let tx_id = vec![0x42u8; 32];
        let t = Table::with(&hex::encode(&tx_id), b"permaweb via arweave-ns");
        let got = fetch_and_verify(&t, &Target::Arweave(tx_id)).unwrap();
        assert_eq!(got.evidence.weakest(), Strength::RpcClaimOnly);
        assert!(got.is_displayable());

        let zero_tx = vec![0u8; 32];
        let tz = Table::with(&hex::encode(&zero_tx), b"permaweb");
        let zero_got = fetch_and_verify(&tz, &Target::Arweave(zero_tx)).unwrap();
        assert_eq!(zero_got.evidence.weakest(), Strength::Refused);
    }

    #[test]
    fn an_https_target_refuses_userinfo_an_empty_host_and_backslashes() {
        for bad_url in [
            "https://user:pass@example.com/page",
            "https://:443/page",
            "https://example.com\\evil/page",
        ] {
            let t = Table::with(bad_url, b"<html></html>");
            assert!(
                fetch_and_verify(&t, &Target::Https(bad_url.to_string())).is_err(),
                "{bad_url:?} must be refused"
            );
        }
    }
}
