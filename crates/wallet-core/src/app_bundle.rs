//! A `.bud` site's app bundle, verified where the page is shown.
//!
//! A gateway serves a site under a name and says which bundle it served
//! (`x-bud-app-bundle`). A browser does not take the gateway's word: it asks
//! a node for the bundle (`bud_bnsGetAppBundle`) and for the name's proof
//! (`bud_bnsProof`), checks the proof against a header it verified itself,
//! and recomputes the bundle's digest from what the proof binds. The digest
//! is the node's own (`AppBundle::digest`), recomputed byte for byte; the
//! vector test pins the two together.
//!
//! What is checked: the proof folds to the header's root; the bundle names
//! the proved owner; the bundle's content is what the name's leaf binds
//! (the `BudNameBinding` digest is recomputed from name, owner and content);
//! the manifest record names that content; the policy is the one the
//! name's `app.policy` record binds, or the site default when it sets none;
//! and the bundle's window holds at the header's epoch.

use sha2::{Digest, Sha256};

use crate::bns::{verify_bns_proof, HeaderSource};

/// The bundle format this verifier reads.
const APP_BUNDLE_VERSION: u16 = 1;
/// The longest window a bundle may be valid for, in epochs.
const MAX_LIFETIME_EPOCHS: u64 = 1_000_000;
/// The record a name binds its isolation policy with.
const POLICY_RECORD: &str = "app.policy";

const BUNDLE_TAG: &[u8] = b"BDLM_BUD_APP_BUNDLE_V1";
const POLICY_TAG: &[u8] = b"BDLM_BUD_APP_POLICY_V1";
const BINDING_TAG: &[u8] = b"BDLM_BUD_BNS_BINDING_V1";

/// SHA-256 over length-prefixed fields, the node's `hash_fields_bytes`.
fn hash_fields(fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finalize().into()
}

/// A content reference as the bundle carries it.
///
/// Convenience: named by the signature of `content_binding`, which `verify_app_bundle` calls for `crates/wallet-core/src/lib.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleContent {
    /// Whether the content is public.
    pub public: bool,
    /// The content digest.
    pub digest: [u8; 32],
    /// The content length.
    pub len: u64,
    /// The object commitment.
    pub object: [u8; 32],
    /// The NFT the reference names, if any.
    pub nft: Option<[u8; 32]>,
}

/// The fields of the manifest object's record the digest commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BundleRecord {
    pub commitment: [u8; 32],
    pub content_digest: [u8; 32],
    pub content_len: u64,
    pub content_public: bool,
    pub object_len: u64,
    pub codec: u16,
    pub segments_root: [u8; 32],
}

/// An isolation policy.
///
/// Convenience: a field of `VerifiedAppBundle`, which `crates/wallet-core/src/lib.rs` returns to the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePolicy {
    pub allowed_origins: Vec<String>,
    pub storage_quota_bytes: u64,
    pub rpc_methods: Vec<String>,
    pub worker_scripts_allowed: bool,
    pub network_access: bool,
    pub max_frame_bytes: u32,
}

impl BundlePolicy {
    /// The policy of a name that binds none.
    #[must_use]
    fn site_default() -> Self {
        Self {
            allowed_origins: vec!["self".to_owned()],
            storage_quota_bytes: 1 << 30,
            rpc_methods: vec!["bud_bns".to_owned(), "bud_storageGet".to_owned()],
            worker_scripts_allowed: false,
            network_access: false,
            max_frame_bytes: 1 << 20,
        }
    }

    fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        let strings = |field: &str| -> Result<Vec<String>, String> {
            value
                .get(field)
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| format!("policy.{field} is missing"))?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("policy.{field} holds a non-string"))
                })
                .collect()
        };
        let flag = |field: &str| {
            value
                .get(field)
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| format!("policy.{field} is missing"))
        };
        Ok(Self {
            allowed_origins: strings("allowed_origins")?,
            storage_quota_bytes: json_u64(value, "storage_quota_bytes")?,
            rpc_methods: strings("rpc_methods")?,
            worker_scripts_allowed: flag("worker_scripts_allowed")?,
            network_access: flag("network_access")?,
            max_frame_bytes: u32::try_from(json_u64(value, "max_frame_bytes")?)
                .map_err(|_| "policy.max_frame_bytes is out of range".to_owned())?,
        })
    }

    /// The node's `AppIsolationPolicy::digest`.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let flags = [
            u8::from(self.worker_scripts_allowed),
            u8::from(self.network_access),
        ];
        let quota = self.storage_quota_bytes.to_le_bytes();
        let frame = u64::from(self.max_frame_bytes).to_le_bytes();
        let origin_count = (self.allowed_origins.len() as u64).to_le_bytes();
        let method_count = (self.rpc_methods.len() as u64).to_le_bytes();
        let mut fields: Vec<&[u8]> = vec![POLICY_TAG, &flags, &quota, &frame, &origin_count];
        fields.extend(self.allowed_origins.iter().map(String::as_bytes));
        fields.push(&method_count);
        fields.extend(self.rpc_methods.iter().map(String::as_bytes));
        hash_fields(&fields)
    }
}

/// The `BudNameBinding` digest the name leaf commits to.
#[must_use]
pub fn content_binding(name: &str, owner: &[u8; 32], content: &BundleContent) -> [u8; 32] {
    let kind = [u8::from(!content.public)];
    let nft_flag = [u8::from(content.nft.is_some())];
    let nft = content.nft.unwrap_or([0u8; 32]);
    hash_fields(&[
        BINDING_TAG,
        name.as_bytes(),
        owner,
        &kind,
        &content.digest,
        &content.len.to_le_bytes(),
        &content.object,
        &nft_flag,
        &nft,
    ])
}

/// The fields a bundle digest commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BundleFields {
    pub name: String,
    pub owner: [u8; 32],
    pub content: BundleContent,
    pub record: BundleRecord,
    pub policy: BundlePolicy,
    pub bns_root: [u8; 32],
    pub height: u64,
    pub issued_epoch: u64,
    pub expires_epoch: u64,
}

impl BundleFields {
    /// The node's `AppBundle::digest`.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let binding = content_binding(&self.name, &self.owner, &self.content);
        let r = &self.record;
        hash_fields(&[
            BUNDLE_TAG,
            &APP_BUNDLE_VERSION.to_le_bytes(),
            &binding,
            &r.commitment,
            &r.content_digest,
            &r.content_len.to_le_bytes(),
            &r.object_len.to_le_bytes(),
            &r.codec.to_le_bytes(),
            &r.segments_root,
            &self.policy.digest(),
            &self.bns_root,
            &self.height.to_le_bytes(),
            &self.issued_epoch.to_le_bytes(),
            &self.expires_epoch.to_le_bytes(),
        ])
    }
}

/// What a verified bundle says.
///
/// Convenience: the answer of `verify_app_bundle`, which `crates/wallet-core/src/lib.rs` returns to the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAppBundle {
    /// The bundle's digest, as a gateway names it.
    pub digest: [u8; 32],
    /// The manifest object the name serves.
    pub manifest: [u8; 32],
    /// The policy the page runs under.
    pub policy: BundlePolicy,
    /// The header the bundle was checked against.
    pub height: u64,
}

impl VerifiedAppBundle {
    /// The JSON form the bindings return.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "digest": hex::encode(self.digest),
            "manifest": hex::encode(self.manifest),
            "height": self.height,
            "policy": {
                "allowed_origins": self.policy.allowed_origins,
                "storage_quota_bytes": self.policy.storage_quota_bytes,
                "rpc_methods": self.policy.rpc_methods,
                "worker_scripts_allowed": self.policy.worker_scripts_allowed,
                "network_access": self.policy.network_access,
                "max_frame_bytes": self.policy.max_frame_bytes,
            },
        })
        .to_string()
    }
}

fn json_u64(value: &serde_json::Value, field: &str) -> Result<u64, String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("bundle field {field} is missing"))
}

/// A `[u8; 32]` as serde writes it: an array of 32 numbers.
fn json_bytes32(value: Option<&serde_json::Value>, field: &str) -> Result<[u8; 32], String> {
    let items = value
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("bundle field {field} is missing"))?;
    let bytes = items
        .iter()
        .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(|| format!("bundle field {field} is not bytes"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("bundle field {field} is not 32 bytes"))
}

fn content_id_of(
    value: Option<&serde_json::Value>,
    field: &str,
) -> Result<(bool, [u8; 32], u64), String> {
    let id = value.ok_or_else(|| format!("bundle field {field} is missing"))?;
    let public = match id.get("kind").and_then(serde_json::Value::as_str) {
        Some("Public") => true,
        Some("Sealed") => false,
        _ => return Err(format!("bundle field {field}.kind is unknown")),
    };
    Ok((
        public,
        json_bytes32(id.get("digest"), &format!("{field}.digest"))?,
        json_u64(id, "len")?,
    ))
}

/// Read a `bud_bnsGetAppBundle` answer (the result, or the whole JSON-RPC
/// answer) into the fields the digest commits to, with the root left to be
/// filled from a trusted header.
///
/// # Errors
///
/// A field that is missing or malformed.
fn bundle_fields(bundle_json: &str) -> Result<BundleFields, String> {
    let answer: serde_json::Value =
        serde_json::from_str(bundle_json).map_err(|e| format!("bundle is not JSON: {e}"))?;
    let b = match answer.get("result") {
        Some(result) if result.is_object() => result,
        _ => &answer,
    };
    if json_u64(b, "version")? != u64::from(APP_BUNDLE_VERSION) {
        return Err("unknown bundle version".into());
    }
    let owner_hex = b
        .get("owner")
        .and_then(serde_json::Value::as_str)
        .ok_or("bundle field owner is missing")?;
    let owner = <[u8; 32]>::try_from(
        hex::decode(owner_hex.strip_prefix("0x").unwrap_or(owner_hex))
            .map_err(|_| "bundle field owner is not hex")?
            .as_slice(),
    )
    .map_err(|_| "bundle field owner is not 32 bytes")?;
    let c = b.get("content").ok_or("bundle field content is missing")?;
    let (public, digest, len) = content_id_of(c.get("content_id"), "content.content_id")?;
    let nft = match c.get("nft_id") {
        Some(v) if !v.is_null() => Some(json_bytes32(Some(v), "content.nft_id")?),
        _ => None,
    };
    let content = BundleContent {
        public,
        digest,
        len,
        object: json_bytes32(c.get("object_commitment"), "content.object_commitment")?,
        nft,
    };
    let r = b
        .get("manifest_record")
        .ok_or("bundle field manifest_record is missing")?;
    let (record_public, record_digest, record_len) =
        content_id_of(r.get("content_id"), "manifest_record.content_id")?;
    let record = BundleRecord {
        commitment: json_bytes32(r.get("commitment"), "manifest_record.commitment")?,
        content_digest: record_digest,
        content_len: record_len,
        content_public: record_public,
        object_len: json_u64(r, "object_len")?,
        codec: u16::try_from(json_u64(r, "codec")?).map_err(|_| "codec is out of range")?,
        segments_root: json_bytes32(r.get("segments_root"), "manifest_record.segments_root")?,
    };
    Ok(BundleFields {
        name: b
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or("bundle field name is missing")?
            .to_owned(),
        owner,
        content,
        record,
        policy: BundlePolicy::from_json(b.get("policy").ok_or("bundle field policy is missing")?)?,
        bns_root: [0u8; 32],
        height: json_u64(b, "height")?,
        issued_epoch: json_u64(b, "issued_epoch")?,
        expires_epoch: json_u64(b, "expires_epoch")?,
    })
}

/// Verify the app bundle of `name` against a header the page trusts.
///
/// `bundle_json` is the `bud_bnsGetAppBundle` answer and `proof_json` the
/// `bud_bnsProof` answer at the same height. Nothing in the bundle is taken
/// on the node's word: every field is checked against the proof, and the
/// proof against `headers`.
///
/// # Errors
///
/// Every refusal of [`verify_bns_proof`], and a bundle for another name,
/// owner, height or content than the proof binds, a manifest record of
/// other content, a policy other than the one the name binds, or a window
/// that does not hold at the header's epoch.
///
/// Convenience: called by the `#[wasm_bindgen]` export `verify_app_bundle` in `crates/wallet-core/src/lib.rs`.
pub fn verify_app_bundle<S: HeaderSource + ?Sized>(
    name: &str,
    bundle_json: &str,
    proof_json: &str,
    headers: &S,
) -> Result<VerifiedAppBundle, String> {
    let proven = verify_bns_proof(name, proof_json, headers)?;
    let held = proven.record.ok_or("the name is not held")?;
    let mut fields = bundle_fields(bundle_json)?;
    if fields.name != name {
        return Err("the bundle is for another name".into());
    }
    if fields.owner != held.owner {
        return Err("the bundle names another owner".into());
    }
    if fields.height != proven.height {
        return Err("the bundle and the proof name different headers".into());
    }
    // The proof folded with this binding in the leaf; it binds exactly one
    // name, owner and content.
    let answer: serde_json::Value =
        serde_json::from_str(proof_json).map_err(|e| format!("proof is not JSON: {e}"))?;
    let proof = match answer.get("result") {
        Some(result) if result.is_object() => result,
        _ => &answer,
    };
    let bound = proof
        .get("entry")
        .and_then(|e| e.get("content_binding"))
        .and_then(serde_json::Value::as_str)
        .ok_or("the name binds no content")?;
    let bound = hex::decode(bound.strip_prefix("0x").unwrap_or(bound))
        .map_err(|_| "the content binding is not hex")?;
    if bound.as_slice() != content_binding(name, &fields.owner, &fields.content) {
        return Err("the bundle's content is not what the name binds".into());
    }
    let r = &fields.record;
    if r.commitment != fields.content.object
        || r.content_digest != fields.content.digest
        || r.content_len != fields.content.len
        || r.content_public != fields.content.public
    {
        return Err("the manifest record names other content".into());
    }
    let policy = match held.records.get(POLICY_RECORD) {
        Some(text) => {
            let value: serde_json::Value =
                serde_json::from_str(text).map_err(|_| "the policy record does not parse")?;
            BundlePolicy::from_json(&value)?
        }
        None => BundlePolicy::site_default(),
    };
    if policy != fields.policy {
        return Err("the name binds another policy".into());
    }
    let (root, epoch) = headers
        .bns_root_at(fields.height)
        .ok_or("no trusted header at the bundle's height")?;
    if fields.issued_epoch > fields.expires_epoch
        || epoch < fields.issued_epoch
        || fields.expires_epoch - fields.issued_epoch > MAX_LIFETIME_EPOCHS
        || epoch >= fields.expires_epoch
    {
        return Err("the bundle is outside its window".into());
    }
    fields.bns_root = root;
    Ok(VerifiedAppBundle {
        digest: fields.digest(),
        manifest: fields.content.object,
        policy: fields.policy.clone(),
        height: fields.height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bundle the node's `app_bundle_digest_matches_the_wallet_vector`
    /// digests: both crates pin the same bytes.
    fn vector() -> BundleFields {
        BundleFields {
            name: "alice.bud".to_owned(),
            owner: [1; 32],
            content: BundleContent {
                public: true,
                digest: [2; 32],
                len: 10,
                object: [3; 32],
                nft: None,
            },
            record: BundleRecord {
                commitment: [3; 32],
                content_digest: [2; 32],
                content_len: 10,
                content_public: true,
                object_len: 100,
                codec: 0,
                segments_root: [4; 32],
            },
            policy: BundlePolicy::site_default(),
            bns_root: [5; 32],
            height: 7,
            issued_epoch: 10,
            expires_epoch: 100,
        }
    }

    #[test]
    fn the_wallet_bundle_digest_is_the_nodes() {
        assert_eq!(
            hex::encode(vector().digest()),
            "cf1da2039d4b661673c27b3cb9e66a0fe9f31b4b71de01cb45b649fdcf5dc664"
        );
    }

    #[test]
    fn a_bundle_answer_reads_into_the_fields_the_digest_commits_to() {
        let bytes = |b: u8| serde_json::json!(vec![b; 32]);
        let answer = serde_json::json!({
            "result": {
                "version": 1,
                "name": "alice.bud",
                "owner": hex::encode([1u8; 32]),
                "content": {
                    "content_id": { "kind": "Public", "digest": bytes(2), "len": 10 },
                    "object_commitment": bytes(3),
                    "nft_id": null,
                },
                "manifest_record": {
                    "content_id": { "kind": "Public", "digest": bytes(2), "len": 10 },
                    "object_len": 100,
                    "commitment": bytes(3),
                    "codec": 0,
                    "segments_root": bytes(4),
                },
                "policy": {
                    "allowed_origins": ["self"],
                    "storage_quota_bytes": 1u64 << 30,
                    "rpc_methods": ["bud_bns", "bud_storageGet"],
                    "worker_scripts_allowed": false,
                    "network_access": false,
                    "max_frame_bytes": 1u32 << 20,
                },
                "height": 7,
                "issued_epoch": 10,
                "expires_epoch": 100,
            }
        });
        let mut fields = bundle_fields(&answer.to_string()).unwrap();
        fields.bns_root = [5; 32];
        assert_eq!(fields, vector());
        // A changed policy is another digest.
        let mut wider = vector();
        wider.policy.network_access = true;
        assert_ne!(wider.digest(), vector().digest());
    }
}
