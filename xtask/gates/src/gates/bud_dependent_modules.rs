//! Static gate: dependent application modules (BNS, `SocialFi`, Data Market, and
//! the Education Domain) bind B.U.D. `ContentRef` / `ContentId` and never use
//! retired 2.0 `RegisterManifest` registration (Section 5.6).

use std::path::Path;

fn read_rel(root: &Path, rel: &str) -> Result<String, String> {
    let p = root.join(rel);
    std::fs::read_to_string(&p).map_err(|e| format!("cannot read `{rel}`: {e}"))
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

fn check(root: &Path) -> Result<String, String> {
    let bns_rel = "src/bns/bud.rs";
    let socialfi_rel = "src/socialfi/nft_folders.rs";
    let market_rel = ["src/", "data", "_market/mod.rs"].concat();
    let edu_rel = ["src/", "education", "_domain/mod.rs"].concat();

    let bns_prod = strip_cfg_test(&read_rel(root, bns_rel)?).to_string();
    for needle in [
        "BudBnsResolver",
        "set_bud_content",
        "resolve_via_bud_view",
        "ContentRef",
    ] {
        if !bns_prod.contains(needle) {
            return Err(format!("`{bns_rel}` missing required symbol `{needle}`"));
        }
    }

    let socialfi_prod = strip_cfg_test(&read_rel(root, socialfi_rel)?).to_string();
    for needle in [
        "NftFolderRegistry",
        "mint_bud_nft",
        "burn_bud_nft",
        "UnauthorizedSealedObject",
        "meta: NftMeta",
        "content_id: cid",
    ] {
        if !socialfi_prod.contains(needle) {
            return Err(format!(
                "`{socialfi_rel}` missing required symbol `{needle}`"
            ));
        }
    }

    let market_prod = strip_cfg_test(&read_rel(root, &market_rel)?).to_string();
    for needle in [
        "DataMarketRegistry",
        "settle_purchase_with_grant",
        "GrantPolicy::SALE",
        "validate_view_grant",
        "bud_dataMarketGetListing",
        "bud_dataMarketPurchase",
    ] {
        if !market_prod.contains(needle) {
            return Err(format!("`{market_rel}` missing required symbol `{needle}`"));
        }
    }

    let edu_src = read_rel(root, &edu_rel)?;
    let retired_manifest_tx = ["Register", "Manifest"].concat();
    if edu_src.contains(&retired_manifest_tx) {
        return Err(format!(
            "`{edu_rel}` still references retired 2.0 `{retired_manifest_tx}`"
        ));
    }

    let edu_prod = strip_cfg_test(&edu_src).to_string();
    for needle in [
        "EducationDomainRegistry",
        "BudTx::RegisterObject",
        "register_artifact",
    ] {
        if !edu_prod.contains(needle) {
            return Err(format!("`{edu_rel}` missing required symbol `{needle}`"));
        }
    }

    Ok(String::from(
        "bud-dependent-modules OK: BNS, SocialFi nft_folders, Data Market grants, and Education Domain RegisterObject verified.",
    ))
}

/// Run the gate against `root`.
///
/// # Errors
///
/// Returns an error string when any dependent-module B.U.D. invariant fails.
pub fn run(root: &Path) -> Result<String, String> {
    check(root)
}

/// Run positive and negative synthetic canary checks.
///
/// # Errors
///
/// Returns an error string if the positive fixture fails or any negative fixture passes.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-bud-deps")?;
    let res = (|| -> Result<String, String> {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };

        let market_rel = ["src/", "data", "_market/mod.rs"].concat();
        let edu_rel = ["src/", "education", "_domain/mod.rs"].concat();

        let clean_bns =
            "pub struct BudBnsResolver; pub fn set_bud_content() {} pub fn resolve_via_bud_view() {} // ContentRef\n";
        let clean_socialfi =
            "pub struct NftFolderRegistry; pub enum E { UnauthorizedSealedObject } pub fn mint_bud_nft(meta: NftMeta) { let _ = NftMint { content_id: cid }; } pub fn burn_bud_nft() {}\n";
        let clean_market =
            "pub struct DataMarketRegistry; pub fn settle_purchase_with_grant() { let _ = \"bud_dataMarketGetListing bud_dataMarketPurchase\"; let _ = GrantPolicy::SALE; validate_view_grant(); }\n";
        let clean_edu =
            "pub struct EducationDomainRegistry; pub fn register_artifact() { let _ = \"BudTx::RegisterObject\"; }\n";

        put("src/bns/bud.rs", clean_bns)?;
        put("src/socialfi/nft_folders.rs", clean_socialfi)?;
        put(&market_rel, clean_market)?;
        put(&edu_rel, clean_edu)?;

        check(&dir).map_err(|e| format!("clean canary failed: {e}"))?;

        // Negative canary 1: retired 2.0 manifest registration in the
        // education domain must fail.
        let retired = ["StorageTx::Register", "Manifest"].concat();
        put(&edu_rel, &format!("{clean_edu}// {retired}\n"))?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "canary failed: retired manifest tx in the education domain passed",
            ));
        }
        put(&edu_rel, clean_edu)?;

        // Negative canary 2: missing grant wiring in Data Market must fail.
        put(&market_rel, "pub struct DataMarketRegistry;\n")?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "canary failed: DataMarketRegistry without the one grant row passed",
            ));
        }

        put(&market_rel, clean_market)?;

        // Negative canary 3: an NFT mint that supplies its own content id
        // instead of the object record's must fail.
        put(
            "src/socialfi/nft_folders.rs",
            "pub struct NftFolderRegistry; pub enum E { UnauthorizedSealedObject } pub fn mint_bud_nft(author_name: Option<String>) {} pub fn burn_bud_nft() {}\n",
        )?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "canary failed: mint_bud_nft without metadata and the record's content id passed",
            ));
        }

        Ok(String::from(
            "bud-dependent-modules canary OK: positive tree passed; 3 negative fixtures rejected.",
        ))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}
