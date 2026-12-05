//! `budlum-explorer` duplicates two definitions; if the copies diverge this gate fails.
//!
//! # Why there are copies
//!
//! `budlum-explorer` is a browser core and does not depend on `budlum-core`. Doing so
//! would pull in libp2p, tokio, jsonrpsee and sled, and that dependency graph
//! is unwanted at a browser's trust boundary. The price is two copies:
//!
//! 1. **The name rule.** `crates/budlum-explorer/src/name_rule.rs::check_name` and
//!    `bns_names_are_safe_in_an_address_bar::check_name` apply the same table.
//! 2. **The content identity.** `crates/budlum-explorer/src/content_id.rs::ContentId::of`
//!    and the public hasher in `src/storage/bud3/content_id.rs` both take the
//!    plain SHA-256 of the bytes, with no tag in front.
//!
//! Both can diverge silently, and if they do the outcome is silent too: the
//! scanner accepts a name the chain does not, or the scanner says a byte is
//! verified while the chain computes a different identity. This gate turns
//! those two silences into noise.
//!
//! # What is measured
//!
//! Not a behaviour comparison but a text comparison: the constants that must be
//! identical on both sides - the digest call, character set, refusal class
//! names - are searched for one by one. The `grep` question is "does this
//! text exist", and there are many places where that is the wrong question;
//! here it is the right one, because what is sought is exactly the written
//! form.

use std::fmt::Write as _;
use std::path::Path;

/// The refusal class names that must appear in both copies of the name rule.
const REJECTION_VARIANTS: &[&str] = &[
    "WrongLength",
    "DisallowedCharacter",
    "EmptyLabel",
    "HyphenAtLabelEdge",
    "MixedScript",
    "NoSuffix",
];

/// The character set of the name rule must be written identically in both copies.
const CHARSET_PATTERN: &str = "'a'..='z' | '0'..='9' | '-' | '.'";

/// The length bound.
const LENGTH_BOUND: &str = "(3..=32).contains(&count)";

/// The browser computes a public content id with this call: the plain
/// SHA-256 of the bytes.
const BROWSER_CONTENT_CALL: &str = "Sha256::digest(chunk)";

fn read(root: &Path, rel: &str) -> Result<String, String> {
    let path = root.join(rel);
    std::fs::read_to_string(&path).map_err(|e| format!("{} could not be read: {e}", path.display()))
}

/// # Errors
///
/// When one of the two copies has lost a definition the other carries.
pub fn run(root: &Path) -> Result<String, String> {
    let mut problems: Vec<String> = Vec::new();
    check_name_rule(root, &mut problems)?;
    check_content_id(root, &mut problems)?;
    check_shared_constants(root, &mut problems)?;

    if problems.is_empty() {
        return Ok(String::from(
            "budlum-explorer parity OK: the name rule carries six refusal classes and the same character set, \
             ContentId is the plain SHA-256 of the bytes on both sides, \
             and the size bound and EPOCH_LENGTH agree in all three places",
        ));
    }
    let mut msg = String::new();
    for p in &problems {
        let _ = writeln!(msg, "  {p}");
    }
    Err(msg)
}

/// Do the two name-rule copies carry the same table?
fn check_name_rule(root: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    // -- 1. The name rule ------------------------------------------------
    let browser = read(root, "crates/budlum-explorer/src/name_rule.rs")?;
    let gate = read(
        root,
        "xtask/gates/src/gates/bns_names_are_safe_in_an_address_bar.rs",
    )?;

    for variant in REJECTION_VARIANTS {
        if !browser.contains(variant) {
            problems.push(format!(
                "the {variant} refusal class is missing from crates/budlum-explorer/src/name_rule.rs; the gate carries \
                 it, so the scanner may be accepting something the gate refuses"
            ));
        }
        if !gate.contains(variant) {
            problems.push(format!(
                "{variant} is missing from bns_names_are_safe_in_an_address_bar.rs; \
                 the scanner carries it"
            ));
        }
    }

    if !browser.contains(CHARSET_PATTERN) {
        problems.push(format!(
            "crates/budlum-explorer/src/name_rule.rs does not write the character set as \
             {CHARSET_PATTERN}. The set has widened or narrowed; either way it has to be \
             identical to the chain-side copy"
        ));
    }
    if !gate.contains("'a'..='z' | '0'..='9' | '-' | '.'") {
        problems.push(String::from(
            "the gate's own character set has changed; the two sides have diverged",
        ));
    }
    if !browser.contains(LENGTH_BOUND) {
        problems.push(format!(
            "crates/budlum-explorer/src/name_rule.rs does not enforce the {LENGTH_BOUND} length bound"
        ));
    }

    // The scanner rule must be **narrower** than the chain rule. On the chain
    // side there is still only a length rule; that is not trusted, it is
    // measured.
    let registry = read(root, "src/bns/registry.rs")?;
    if !registry.contains("(3..=32).contains(&char_count)") {
        problems.push(String::from(
            "src/bns/registry.rs no longer enforces the 3..=32 length rule. Either the \
             bound moved or a character-set rule landed. If a character set landed, it has \
             to be reconciled with crates/budlum-explorer/src/name_rule.rs in the same commit: two \
             places deciding what a name may contain, drifting apart unaware of each \
             other, is worse than one place deciding badly",
        ));
    }

    Ok(())
}

/// The core public hasher absorbs the bytes into a bare SHA-256 state.
const CORE_CONTENT_STATE: &str = "hasher: Sha256,";

/// A tag absorbed before the bytes would change every public id; the core
/// public hasher must absorb the content alone.
const CORE_CONTENT_ABSORB: &str = "self.hasher.update(bytes);";

/// Do the two `ContentId` definitions produce the same identity?
fn check_content_id(root: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    // -- 2. The content identity -----------------------------------------
    let browser_cid = read(root, "crates/budlum-explorer/src/content_id.rs")?;
    let core_cid = read(root, "src/storage/bud3/content_id.rs")?;
    content_id_problems(&browser_cid, &core_cid, problems);
    Ok(())
}

fn content_id_problems(browser_cid: &str, core_cid: &str, problems: &mut Vec<String>) {
    if !browser_cid.contains(BROWSER_CONTENT_CALL) {
        problems.push(format!(
            "crates/budlum-explorer/src/content_id.rs does not compute {BROWSER_CONTENT_CALL}; \
             the identity the scanner computes will not equal the chain's, and every \
             verification fails silently"
        ));
    }
    let Some(public) = core_cid.find("impl PublicHasher").map(|at| &core_cid[at..]) else {
        problems.push(String::from(
            "src/storage/bud3/content_id.rs has no PublicHasher; the scanner cannot \
             mirror a public content id it cannot find",
        ));
        return;
    };
    if !core_cid.contains(CORE_CONTENT_STATE) || !public.contains(CORE_CONTENT_ABSORB) {
        problems.push(String::from(
            "src/storage/bud3/content_id.rs no longer absorbs the bytes alone into a bare \
             SHA-256 state. The scanner hashes the bytes with nothing in front; the chain \
             copy has to do the same",
        ));
    }
}

/// Is the first constant item with this name written with this exact text?
fn const_line<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("const {name}:");
    text.lines().map(str::trim).find(|l| l.contains(&needle))
}

/// Are the constants repeated in three places identical?
fn check_shared_constants(root: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    // -- 3. Size bound: identical in three places ------------------------
    let browser_fetch = read(root, "crates/budlum-explorer/src/fetch.rs")?;
    let core_gateway = read(root, "src/storage/bud3/content_gateway.rs")?;
    let browser_lc = read(root, "crates/budlum-explorer/src/light_client.rs")?;
    let chain = read(root, "src/chain/blockchain.rs")?;
    shared_constant_problems(&browser_fetch, &core_gateway, &browser_lc, &chain, problems);
    Ok(())
}

fn shared_constant_problems(
    browser_fetch: &str,
    core_gateway: &str,
    browser_lc: &str,
    chain: &str,
    problems: &mut Vec<String>,
) {
    let browser_limit = const_line(browser_fetch, "MAX_CONTENT_BYTES").map(value_of);
    let core_limit = const_line(core_gateway, "MAX_GATEWAY_CONTENT_BYTES").map(value_of);
    if browser_limit.is_none() || browser_limit != core_limit {
        problems.push(String::from(
            "the content size bound has diverged between crates/budlum-explorer/src/fetch.rs and \
             src/storage/bud3/content_gateway.rs. Two different bounds open a gap where one \
             accepts what the other refuses",
        ));
    }

    // -- 4. Epoch length ---------------------------------------------------
    let browser_epoch = const_line(browser_lc, "EPOCH_LENGTH").map(value_of);
    let chain_epoch = const_line(chain, "EPOCH_LENGTH").map(value_of);
    if browser_epoch.is_none() || browser_epoch != chain_epoch {
        problems.push(String::from(
            "EPOCH_LENGTH has diverged between src/chain/blockchain.rs and \
             crates/budlum-explorer/src/light_client.rs. The scanner would take the wrong headers \
             for an epoch boundary, and the chain it follows would not be the chain \
             itself",
        ));
    }
}

/// The text right of the `=` of a constant line.
fn value_of(line: &str) -> &str {
    line.split_once('=').map_or("", |(_, v)| v.trim())
}

/// # Errors
///
/// Canaries that do not behave as expected.
pub fn self_test() -> Result<String, String> {
    let mut problems: Vec<String> = Vec::new();

    // Canary: on an empty tree the gate must **not** pass. A gate that cannot
    // read a file and says "no problem" has inspected nothing and called it
    // OK.
    let empty = std::path::Path::new("/nonexistent-explorer-parity-canary");
    if run(empty).is_ok() {
        problems.push(String::from(
            "VACUOUS: the gate passed on a tree it could not read",
        ));
    }

    // Canary: the list of constants sought must not be empty, otherwise the
    // loop checks nothing and the gate always passes.
    if REJECTION_VARIANTS.is_empty() {
        problems.push(String::from(
            "VACUOUS: the refusal class list is empty, the loop searches for nothing",
        ));
    }
    if CHARSET_PATTERN.is_empty() || LENGTH_BOUND.is_empty() {
        problems.push(String::from(
            "VACUOUS: the sought pattern is empty; an empty pattern is found in every text",
        ));
    }

    if !problems.is_empty() {
        let mut msg = String::new();
        for p in &problems {
            let _ = writeln!(msg, "  {p}");
        }
        return Err(msg);
    }
    Ok(String::from(
        "budlum-explorer parity self-test OK: the gate does not pass on a tree it cannot read and none of \
         the patterns it searches for are empty",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_values_must_be_equal_not_just_present() {
        let mut p = Vec::new();
        let fetch = "pub const MAX_CONTENT_BYTES: usize = 10 * 1024 * 1024;";
        let gw = "pub const MAX_GATEWAY_CONTENT_BYTES: usize = 10 * 1024 * 1024;";
        shared_constant_problems(
            fetch,
            gw,
            "pub const EPOCH_LENGTH: u64 = 30;",
            "pub const EPOCH_LENGTH: u64 = 20;",
            &mut p,
        );
        assert_eq!(p.len(), 1);
        p.clear();
        shared_constant_problems(
            fetch,
            gw,
            "pub const EPOCH_LENGTH: u64 = 10;",
            "pub const EPOCH_LENGTH: u64 = 10;",
            &mut p,
        );
        assert!(p.is_empty());
    }

    #[test]
    fn size_bound_dropped_on_both_sides_fails() {
        let mut p = Vec::new();
        let epoch = "pub const EPOCH_LENGTH: u64 = 10;";
        shared_constant_problems("", "", epoch, epoch, &mut p);
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn core_content_id_must_absorb_the_bytes_alone() {
        let browser = "ContentId(Sha256::digest(chunk).into())";
        let core = "struct PublicHasher {\n    hasher: Sha256,\n}\nimpl PublicHasher {\n    fn update(&mut self, bytes: &[u8]) {\n        self.hasher.update(bytes);\n    }\n}";
        let mut p = Vec::new();
        content_id_problems(browser, core, &mut p);
        assert!(p.is_empty(), "{p:?}");
        let tagged = core.replace("self.hasher.update(bytes);", "self.hasher.update(TAG);");
        content_id_problems(browser, &tagged, &mut p);
        assert_eq!(p.len(), 1);
        p.clear();
        content_id_problems("hash_fields_bytes(&[TAG, chunk])", core, &mut p);
        assert_eq!(p.len(), 1);
    }
}
