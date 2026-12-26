//! Static gate: a name, an NFT and a data-market access stand on a live B.U.D.
//! object or grant row, and the doors that check it are the ones a block runs.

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

const BNS: &str = "src/bns/bud.rs";
const EXECUTOR: &str = "src/execution/executor.rs";

/// What each file must hold: the resolver of a name's content, and in the
/// executor the refusals of an NFT over an object nobody stores, of an NFT over
/// somebody else's sealed object, and of a data access or an AI read without a
/// live grant row.
const NEEDLES: &[(&str, &[&str])] = &[
    (
        BNS,
        &[
            "BudBnsResolver",
            "set_bud_content",
            "resolve_via_bud_view",
            "ContentRef",
        ],
    ),
    (
        EXECUTOR,
        &[
            "BudBnsResolver::set_bud_content(",
            ".resolve_live_object(&data.object)",
            "\"nft_unknown_object\"",
            "\"nft_sealed_not_owner\"",
            "_grant_without_bud_grant\"",
            "Self::require_live_bud_row(",
        ],
    ),
];

fn check(root: &Path) -> Result<String, String> {
    for (rel, needles) in NEEDLES {
        let source = read_rel(root, rel)?;
        let production = strip_cfg_test(&source);
        if let Some(missing) = needles.iter().find(|needle| !production.contains(**needle)) {
            return Err(format!("`{rel}` missing required symbol `{missing}`"));
        }
    }
    Ok(String::from(
        "bud-dependent-modules OK: names, NFTs and data-market accesses stand on live B.U.D. objects and rows in the executor's own doors.",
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

        let clean = |skip: &str| -> Result<(), String> {
            for (rel, needles) in NEEDLES {
                let kept: Vec<&str> = needles.iter().copied().filter(|n| *n != skip).collect();
                put(rel, &format!("fn door() {{ {} }}\n", kept.join(" ")))?;
            }
            Ok(())
        };
        clean("")?;
        check(&dir).map_err(|e| format!("clean canary failed: {e}"))?;

        let mut refused = 0_usize;
        for (rel, needles) in NEEDLES {
            for needle in *needles {
                clean(needle)?;
                if check(&dir).is_ok() {
                    return Err(format!("canary failed: `{rel}` passed without `{needle}`"));
                }
                refused += 1;
            }
        }

        // A check only a test runs is no check of a block.
        clean("")?;
        let body = read_rel(&dir, EXECUTOR)?;
        put(EXECUTOR, &format!("#[cfg(test)]\nmod tests {{\n{body}}}\n"))?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "canary failed: doors that only a test holds passed",
            ));
        }

        Ok(format!(
            "bud-dependent-modules canary OK: positive tree passed; {} negative fixtures rejected.",
            refused + 1
        ))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}
