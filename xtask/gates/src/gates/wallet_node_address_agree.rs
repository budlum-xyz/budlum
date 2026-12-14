//! The wallet and the node must derive the same address from the same keys.
//!
//! An account's address is its Address V4: `address_v4(policy_commitment(..))`
//! in `src/crypto/auth_policy.rs`, and its keys come from the mnemonic through
//! `src/crypto/key_derivation.rs`. The wallet is a separate workspace built as
//! a `cdylib`, so the compiler cannot see a second copy drift from the node's.
//! The wallet therefore compiles the node's own files: `crates/wallet-core/
//! src/crypto.rs` mounts both by `#[path]`.
//!
//! # Why this is worth a gate
//!
//! If the two ever diverge, a wallet displays an address the chain will never
//! credit, and value sent there is unspendable. There is no error, no panic,
//! and no failing test: both sides work perfectly and disagree. One file
//! cannot disagree with itself, so the gate holds the single-source shape:
//!
//!   * the node file defines `pub fn address_v4` and absorbs the recorded
//!     `BDLM_ADDRESS_V4` tag before the policy commitment,
//!   * wallet-core mounts that file and `key_derivation.rs` by path,
//!   * no wallet-core source carries an address tag of its own (a second
//!     derivation is the drift this gate exists to stop),
//!   * the retired V2 derivation in `src/crypto/primitives.rs`, if it is
//!     still declared, refuses rather than computing an address, and
//!   * the CLI wallet reads the same BIP39 word list and the same key
//!     derivation module as wallet-core.

use std::fs;
use std::path::Path;

/// The one Address V4 derivation.
const NODE_FILE: &str = "src/crypto/auth_policy.rs";
const NODE_FN: &str = "pub fn address_v4";
/// The recorded tag: changing it moves every address in the system.
// The declaration, with or without `pub`: the wallet mounts this very file,
// so the bytes are shared whatever the visibility.
const ADDRESS_TAG_DECL: &str = "const ADDRESS_TAG: &[u8] = b\"BDLM_ADDRESS_V4\";";

/// The wallet's mount of the node's files.
const MOUNT_FILE: &str = "crates/wallet-core/src/crypto.rs";
const MOUNTS: &[&str] = &[
    "#[path = \"../../../src/crypto/auth_policy.rs\"]",
    "#[path = \"../../../src/crypto/key_derivation.rs\"]",
];
/// The wallet's own sources, which must not carry a second derivation.
const WALLET_SRC: &str = "crates/wallet-core/src";
/// Byte-string prefixes that would start an address derivation of its own.
const ADDRESS_TAG_PREFIXES: &[&str] = &["b\"BDLM_ADDRESS_", "b\"BUDLUM_ADDRESS_"];

/// The retired V2 derivation: present only as a refusal.
const RETIRED_FILE: &str = "src/crypto/primitives.rs";
const RETIRED_FN: &str = "pub fn wallet_address_from_ml_dsa_87_public_key";

/// The command-line wallet in the node crate.
const CLI_WALLET_FILE: &str = "src/wallet/mod.rs";
/// The one BIP39 word list both wallets read.
const WORDLIST_FILE: &str = "crates/wallet-core/src/bip39_wordlist.rs";
/// The key derivation both wallets call.
const KEY_DERIVATION: &str = "crate::crypto::key_derivation::";

/// Reads the body of the first function starting with `signature`.
///
/// Returns the text between the opening brace and its match, so a later
/// function in the same file cannot leak into the answer.
fn function_body(text: &str, signature: &str) -> Option<String> {
    let start = text.find(signature)?;
    let rest = text.get(start..)?;
    let open = rest.find('{')?;
    let bytes = rest.as_bytes();
    let mut depth = 0usize;
    for (idx, byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return rest.get(open + 1..idx).map(str::to_string);
                }
            }
            _ => {}
        }
    }
    None
}

/// The text without `//` comments, so a mention in prose proves nothing.
fn code_only(text: &str) -> String {
    text.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn read(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("cannot read {rel}: {e}"))
}

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The node's derivation absorbs the recorded tag before the commitment.
fn node_findings(root: &Path) -> Result<Vec<String>, String> {
    let text = read(root, NODE_FILE)?;
    let mut findings = Vec::new();
    if !text.contains(ADDRESS_TAG_DECL) {
        findings.push(format!(
            "{NODE_FILE}: the address tag is no longer `{ADDRESS_TAG_DECL}` - if it changed on \
             purpose, every existing address changed with it"
        ));
    }
    let body = code_only(
        &function_body(&text, NODE_FN)
            .ok_or_else(|| format!("{NODE_FILE}: `{NODE_FN}` not found - was it renamed?"))?,
    );
    match (body.find("ADDRESS_TAG"), body.find("policy")) {
        (Some(tag), Some(input)) if tag < input => {}
        (Some(_), Some(_)) => findings.push(format!(
            "{NODE_FILE}: `{NODE_FN}` absorbs the policy before ADDRESS_TAG; a trailing tag \
             does not domain-separate a prefix-extendable input"
        )),
        _ => findings.push(format!(
            "{NODE_FILE}: `{NODE_FN}` does not absorb both ADDRESS_TAG and the policy \
             commitment"
        )),
    }
    Ok(findings)
}

/// The wallet compiles the node's files and has no derivation of its own.
fn wallet_findings(root: &Path) -> Result<Vec<String>, String> {
    let mount = code_only(&read(root, MOUNT_FILE)?);
    let mut findings = Vec::new();
    for m in MOUNTS {
        if !mount.contains(m) {
            findings.push(format!(
                "{MOUNT_FILE} no longer mounts `{m}`: the wallet would derive from a copy"
            ));
        }
    }
    let mut files = Vec::new();
    rust_files(&root.join(WALLET_SRC), &mut files);
    files.sort();
    for path in files {
        let text = code_only(&fs::read_to_string(&path).unwrap_or_default());
        for prefix in ADDRESS_TAG_PREFIXES {
            if text.contains(prefix) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                findings.push(format!(
                    "{rel} carries an address tag of its own (`{prefix}...`): a second \
                     derivation can drift from {NODE_FILE}"
                ));
            }
        }
    }
    Ok(findings)
}

/// The retired V2 function, if declared, refuses.
fn retired_findings(root: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(root.join(RETIRED_FILE)) else {
        return Vec::new();
    };
    let Some(body) = function_body(&text, RETIRED_FN) else {
        return Vec::new();
    };
    let body = code_only(&body);
    if body.contains("Err(") && !body.contains("::new()") {
        Vec::new()
    } else {
        vec![format!(
            "{RETIRED_FILE}: `{RETIRED_FN}` computes an address again; the V2 derivation is \
             retired and must refuse"
        )]
    }
}

/// The CLI wallet reads the shared word list and the shared key derivation.
/// Absent in a staged canary tree, where there is nothing to compare.
fn cli_wallet_findings(root: &Path) -> Vec<String> {
    let Ok(cli) = fs::read_to_string(root.join(CLI_WALLET_FILE)) else {
        return Vec::new();
    };
    let cli = code_only(&cli);
    let mut findings = Vec::new();
    if !cli.contains(WORDLIST_FILE) {
        findings.push(format!(
            "{CLI_WALLET_FILE} does not read the shared word list {WORDLIST_FILE}"
        ));
    }
    if !cli.contains(KEY_DERIVATION) {
        findings.push(format!(
            "{CLI_WALLET_FILE} does not derive its keys through `{KEY_DERIVATION}`"
        ));
    }
    findings
}

/// # Errors
///
/// Returns every finding when the wallet could derive an address the node
/// would not, or when a side cannot be read.
pub fn run(root: &Path) -> Result<String, String> {
    let mut findings = node_findings(root)?;
    findings.extend(wallet_findings(root)?);
    findings.extend(retired_findings(root));
    findings.extend(cli_wallet_findings(root));
    if findings.is_empty() {
        return Ok(format!(
            "Wallet and node agree on address derivation: wallet-core compiles {NODE_FILE} \
             and key_derivation.rs by path, and no second derivation exists."
        ));
    }
    let mut msg = format!(
        "{} finding(s) on the wallet/node address:\n",
        findings.len()
    );
    for f in &findings {
        msg.push_str("  ");
        msg.push_str(f);
        msg.push('\n');
    }
    msg.push_str(
        "\n  The wallet and the node must produce the same address for the same keys.\n  \
         When they diverge the wallet shows an address the chain will never credit,\n  \
         and the funds sent to it cannot be spent. Nothing errors: both sides work,\n  \
         and disagree.",
    );
    Err(msg)
}

/// A scratch directory for the canaries.
fn scratch_dir() -> Result<std::path::PathBuf, String> {
    crate::gates::rust_literals::exclusive_scratch_dir("budlum-wallet-node-agree")
}

fn write(root: &Path, rel: &str, body: &str) -> Result<(), String> {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().ok_or("staged path has no parent")?)
        .map_err(|e| format!("cannot create staged dir: {e}"))?;
    fs::write(&path, body).map_err(|e| format!("cannot write {rel}: {e}"))
}

const GOOD_NODE: &str = "pub const ADDRESS_TAG: &[u8] = b\"BDLM_ADDRESS_V4\";\n\
pub fn address_v4(policy: &[u8; 32]) -> [u8; 32] {\n    fields(&[ADDRESS_TAG, policy])\n}\n";

fn good_mount() -> String {
    MOUNTS.iter().fold(String::new(), |mut out, m| {
        out.push_str(m);
        out.push_str("\npub mod x;\n");
        out
    })
}

/// Stage a single-source tree, with an optional extra wallet source.
fn stage(dir: &Path, node: &str, mount: &str, wallet_extra: Option<&str>) -> Result<(), String> {
    write(dir, NODE_FILE, node)?;
    write(dir, MOUNT_FILE, mount)?;
    write(dir, "crates/wallet-core/src/lib.rs", "pub mod crypto;\n")?;
    if let Some(extra) = wallet_extra {
        write(dir, "crates/wallet-core/src/address.rs", extra)?;
    }
    Ok(())
}

/// # Errors
///
/// Returns the first canary that misbehaves.
pub fn self_test() -> Result<String, String> {
    let tmp = scratch_dir()?;
    let outcome = (|| -> Result<(), String> {
        let good_mount = good_mount();

        let dir = tmp.join("agree");
        stage(&dir, GOOD_NODE, &good_mount, None)?;
        run(&dir).map_err(|e| format!("canary: a single-source tree was rejected: {e}"))?;

        let dir = tmp.join("tag");
        stage(&dir, &GOOD_NODE.replace("V4", "V5"), &good_mount, None)?;
        if run(&dir).is_ok() {
            return Err("canary: a changed address tag passed".into());
        }

        let dir = tmp.join("order");
        stage(
            &dir,
            &GOOD_NODE.replace("[ADDRESS_TAG, policy]", "[policy, ADDRESS_TAG]"),
            &good_mount,
            None,
        )?;
        if run(&dir).is_ok() {
            return Err("canary: a trailing address tag passed".into());
        }

        let dir = tmp.join("unmounted");
        stage(
            &dir,
            GOOD_NODE,
            &good_mount.replace("auth_policy.rs", "copy.rs"),
            None,
        )?;
        if run(&dir).is_ok() {
            return Err("canary: a wallet that does not mount the node file passed".into());
        }

        let dir = tmp.join("second-copy");
        stage(
            &dir,
            GOOD_NODE,
            &good_mount,
            Some("pub fn address(k: &[u8]) -> [u8; 32] { h(&[b\"BDLM_ADDRESS_V4\", k]) }\n"),
        )?;
        if run(&dir).is_ok() {
            return Err("canary: a second wallet-side derivation passed".into());
        }

        let dir = tmp.join("retired-revived");
        stage(&dir, GOOD_NODE, &good_mount, None)?;
        write(
            &dir,
            RETIRED_FILE,
            &format!("{RETIRED_FN}(k: &[u8]) -> Result<Address, E> {{\n    let mut h = Sha3_256::new();\n    h.update(k);\n    Ok(h.finalize().into())\n}}\n"),
        )?;
        if run(&dir).is_ok() {
            return Err("canary: a revived V2 derivation passed".into());
        }

        let dir = tmp.join("renamed");
        stage(&dir, "pub fn other() {}\n", &good_mount, None)?;
        if run(&dir).is_ok() {
            return Err("canary: a missing node derivation passed instead of failing".into());
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp);
    outcome?;
    Ok(String::from(
        "wallet-node-address-agree canary OK (a single-source tree PASSes; a changed tag, a \
         trailing tag, an unmounted file, a second wallet derivation, a revived V2 derivation \
         and a renamed derivation FAIL).",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_do_not_count_as_code() {
        let body = "// fields(&[ADDRESS_TAG, policy])\nfields(&[policy])\n";
        let code = code_only(body);
        assert!(!code.contains("ADDRESS_TAG"));
    }

    #[test]
    fn self_test_passes() {
        assert!(self_test().is_ok(), "{:?}", self_test());
    }
}
