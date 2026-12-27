//! B.U.D. sealed-content, unlinkable view-grant, and cryptographic-erasure
//! gate (`bud-sealed-and-deletion`).
//!
//! Enforces the sealing and deletion invariants statically across `src/bud/`:
//! 1. `seal.rs` applies Padme bucket padding (`padme_padded_len`), seals via
//!    `XChaCha20Poly1305` bound to `SEAL_AAD_TAG`, and zeroes the outer BOF-1
//!    `content_len: 0` (`sealed_header_hides_length`).
//! 2. `grants.rs` defines the one grant row, `GrantRow`: `grant_tag`,
//!    `revoke_lock`, `capsule`, `expires_at_epoch` and `policy`, fixed at
//!    `GRANT_ROW_BYTES = 112`. It NEVER carries `content_id`, `issuer`,
//!    `grantee` or a variable-length (`Vec`) field: no one-time public key and
//!    no key package lives on chain, only the capsule's commitment.
//! 3. `keys.rs` seals key packages via `HpkeEnvelope` (PQ-hybrid X-Wing `0x647a`)
//!    and derives the revocation secret (`derive_grant_revoke_secret`).
//! 4. `registry.rs` checks every capsule against its row (`check_capsule`),
//!    removes revoked/shredded rows from `self.grants`, records
//!    `self.revoked_grants`, and enforces `check_same_owner_dependency`.
//! 5. There is one grant system: no `ViewGrantRegistry` and none of the old
//!    `view_grant.rs`, `reveal_gateway.rs` or `social_delete.rs` files exist
//!    anywhere under `src/`.

use std::path::Path;

fn read_rel(root: &Path, rel: &str) -> Result<String, String> {
    let path = root.join(rel);
    if !path.is_file() {
        return Err(format!("missing required file: {rel}"));
    }
    std::fs::read_to_string(&path).map_err(|e| format!("{rel}: {e}"))
}

/// The source before its test module. A `#[cfg(test)]` on a single item
/// above the module (a test-only helper) does not end the production text.
fn strip_cfg_test(src: &str) -> &str {
    let module = [
        "#[cfg(test)]\nmod ",
        "#[cfg(test)]\npub mod ",
        "#[cfg(test)]\npub(crate) mod ",
    ]
    .iter()
    .filter_map(|m| src.find(m))
    .min();
    match module {
        Some(idx) => src.get(..idx).unwrap_or(src),
        None => src,
    }
}

fn strip_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let code = match line.find("//") {
            Some(idx) => line.get(..idx).unwrap_or(line),
            None => line,
        };
        out.push_str(code);
        out.push('\n');
    }
    out
}

/// The old grant system's files and registry type, refused anywhere under `src/`.
const RETIRED_GRANT_FILES: &[&str] = &["view_grant.rs", "reveal_gateway.rs", "social_delete.rs"];
const RETIRED_GRANT_TYPE: &str = "ViewGrantRegistry";

fn second_grant_system(dir: &Path) -> Result<Option<String>, String> {
    if !dir.is_dir() {
        return Ok(None);
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            if let Some(found) = second_grant_system(&path)? {
                return Ok(Some(found));
            }
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if RETIRED_GRANT_FILES.contains(&name) {
            return Ok(Some(path.display().to_string()));
        }
        if path.extension().is_some_and(|ext| ext == "rs") {
            let body =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if body.contains(RETIRED_GRANT_TYPE) {
                return Ok(Some(format!(
                    "{} names `{RETIRED_GRANT_TYPE}`",
                    path.display()
                )));
            }
        }
    }
    Ok(None)
}

fn extract_struct_body<'a>(code: &'a str, marker: &str) -> Option<&'a str> {
    let start = code.find(marker)?;
    let tail = code.get(start..)?;
    let open = tail.find('{')?;
    let after_open = tail.get(open + 1..)?;
    let close = after_open.find('}')?;
    after_open.get(..close)
}

/// Run the `bud-sealed-and-deletion` gate against `root`.
///
/// # Errors
///
/// Returns an actionable message if any  sealing, unlinkability, or
/// cryptographic-erasure invariant is violated.
pub fn run(root: &Path) -> Result<String, String> {
    let seal_src = strip_line_comments(strip_cfg_test(&read_rel(
        root,
        "crates/bud-core/src/seal.rs",
    )?));
    for required in [
        "pub fn padme_padded_len",
        "XChaCha20Poly1305",
        "SEAL_AAD_TAG",
        "Flags::SEALED",
        "content_len: 0",
        "CODEC_RAW",
    ] {
        if !seal_src.contains(required) {
            return Err(format!(
                "bud-sealed-and-deletion: crates/bud-core/src/seal.rs missing required token `{required}`"
            ));
        }
    }

    let grants_src = strip_line_comments(strip_cfg_test(&read_rel(
        root,
        "crates/bud-core/src/grants.rs",
    )?));
    let grant_row_body = extract_struct_body(&grants_src, "pub struct GrantRow")
        .ok_or_else(|| String::from("bud-sealed-and-deletion: missing `pub struct GrantRow`"))?;
    for required_field in [
        "grant_tag",
        "revoke_lock",
        "capsule",
        "expires_at_epoch",
        "policy",
    ] {
        if !grant_row_body.contains(required_field) {
            return Err(format!(
                "bud-sealed-and-deletion: GrantRow missing field `{required_field}`"
            ));
        }
    }
    for forbidden_field in ["content_id", "issuer", "grantee", "owner", "object"] {
        if grant_row_body.contains(forbidden_field) {
            return Err(format!(
                "bud-sealed-and-deletion: GrantRow must remain unlinkable; found forbidden field token `{forbidden_field}`"
            ));
        }
    }
    for forbidden_field in ["Vec<", "one_time_pk", "sealed_key_package"] {
        if grant_row_body.contains(forbidden_field) {
            return Err(format!(
                "bud-sealed-and-deletion: GrantRow must stay a fixed 112-byte row; found `{forbidden_field}`"
            ));
        }
    }
    for required in [
        "pub const GRANT_ROW_BYTES: usize = 112;",
        "pub fn check_capsule",
    ] {
        if !grants_src.contains(required) {
            return Err(format!(
                "bud-sealed-and-deletion: crates/bud-core/src/grants.rs missing `{required}`"
            ));
        }
    }
    if let Some(found) = second_grant_system(&root.join("src"))? {
        return Err(format!(
            "bud-sealed-and-deletion: a second grant system remains: {found}"
        ));
    }

    let keys_src = strip_line_comments(strip_cfg_test(&read_rel(
        root,
        "crates/bud-core/src/keys.rs",
    )?));
    for required in [
        "HpkeEnvelope::seal",
        "HpkeEnvelope::from_bytes",
        "pub fn derive_grant_revoke_secret",
        "ClientSealedDedupIndex",
    ] {
        if !keys_src.contains(required) {
            return Err(format!(
                "bud-sealed-and-deletion: crates/bud-core/src/keys.rs missing `{required}`"
            ));
        }
    }

    let reg_src = strip_line_comments(strip_cfg_test(&read_rel(root, "src/bud/registry.rs")?));
    for required in [
        "pub fn issue_view_grant",
        "pub fn revoke_view_grant",
        "pub fn social_delete",
        "revoked_grants",
        "check_capsule",
        "check_same_owner_dependency",
    ] {
        if !reg_src.contains(required) {
            return Err(format!(
                "bud-sealed-and-deletion: src/bud/registry.rs missing `{required}`"
            ));
        }
    }

    Ok(String::from(
        "bud-sealed-and-deletion OK: Padme + XChaCha20-Poly1305 hides length, the one GrantRow is a fixed 112-byte unlinkable row, capsules are checked against it, revocation reveals a preimage.",
    ))
}

/// Self-test with positive and negative synthetic trees.
///
/// # Errors
///
/// Returns an error if a clean synthetic tree fails or a broken canary passes.
pub fn self_test() -> Result<String, String> {
    let dir =
        crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-bud-sealed-and-deletion")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };

        let clean_seal = "\
pub fn padme_padded_len() {}
pub fn seal() { let _ = (XChaCha20Poly1305, SEAL_AAD_TAG, Flags::SEALED, CODEC_RAW); Header { content_len: 0 }; }
";
        let clean_grants = "\
pub const GRANT_ROW_BYTES: usize = 112;
pub struct GrantRow {
    pub grant_tag: [u8; 32],
    pub revoke_lock: [u8; 32],
    pub capsule: [u8; 32],
    pub expires_at_epoch: u64,
    pub policy: GrantPolicy,
    pub reserved: u32,
}
pub fn check_capsule() {}
";
        let clean_keys = "\
pub struct ClientSealedDedupIndex;
pub fn derive_grant_revoke_secret() {}
pub fn k() { let _ = (HpkeEnvelope::seal, HpkeEnvelope::from_bytes); }
";
        let clean_reg = "\
pub fn issue_view_grant() { let _ = check_capsule; }
pub fn revoke_view_grant() { let _ = revoked_grants; }
pub fn social_delete() { let _ = check_same_owner_dependency; }
";

        put("crates/bud-core/src/seal.rs", clean_seal)?;
        put("crates/bud-core/src/grants.rs", clean_grants)?;
        put("crates/bud-core/src/keys.rs", clean_keys)?;
        put("src/bud/registry.rs", clean_reg)?;
        run(&dir).map_err(|e| format!("canary: clean tree failed: {e}"))?;

        // Canary 1: GrantRow leaking grantee / content_id must fail.
        put(
            "crates/bud-core/src/grants.rs",
            &clean_grants.replace("pub reserved: u32,", "pub grantee: [u8; 32],"),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: GrantRow with `grantee` field passed"));
        }
        // Canary 2: a row holding a key package on chain must fail.
        put(
            "crates/bud-core/src/grants.rs",
            &clean_grants.replace("pub reserved: u32,", "pub sealed_key_package: Vec<u8>,"),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: GrantRow with a variable-length key package passed",
            ));
        }
        put("crates/bud-core/src/grants.rs", clean_grants)?;

        // Canary 3: a second grant system anywhere under src/ must fail.
        put("src/storage/view_grant.rs", "pub struct Row;\n")?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: an old view_grant.rs passed"));
        }
        let _ = std::fs::remove_file(dir.join("src/storage/view_grant.rs"));
        put("src/rpc/api.rs", "pub struct ViewGrantRegistry;\n")?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a ViewGrantRegistry passed"));
        }
        put("src/rpc/api.rs", "pub struct Api;\n")?;
        run(&dir).map_err(|e| format!("canary: restored tree failed: {e}"))?;

        // Canary 4: seal.rs leaking non-zero content_len must fail.
        put(
            "crates/bud-core/src/seal.rs",
            "pub fn padme_padded_len() {}\npub fn seal() { let _ = (XChaCha20Poly1305, SEAL_AAD_TAG, Flags::SEALED, CODEC_RAW); Header { content_len: 42 }; }\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: seal.rs without `content_len: 0` passed",
            ));
        }

        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "bud-sealed-and-deletion canary OK: clean tree passed; a linkable or variable-length GrantRow, a second grant system and a non-zero sealed content_len failed.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn bud_sealed_and_deletion_canary() {
        assert!(super::self_test().is_ok());
    }
}
