//! No private blob store: no module keeps a data store of its own.
//!
//! Large data goes to B.U.D.; a module's state keeps only the 32-byte
//! commitment. The gate scans the production code of every state module
//! and fails on two things:
//!
//! - a module that opens its own disk store: a database handle (`sled`,
//!   `rocksdb`, `redb`) or a file it writes (`fs::write`, `File::create`,
//!   `OpenOptions::new`, `create_dir_all`);
//! - a state struct that carries a large byte payload itself: a field named
//!   for content (`content`, `blob`, `file_bytes`, `media`, `weights`, ...)
//!   whose type is `Vec<u8>` or `Bytes`.
//!
//! Test modules are not scanned, nor are protobuf wire messages (a foreign
//! chain's transaction format, not state). The one allowed writer is key
//! material:
//! the sign-once leaf counter of a work-lane key file is a key, not module
//! data.

use std::fmt::Write as _;
use std::path::Path;

/// The directories of the modules whose state the Module Root Tree commits.
const MODULE_DIRS: &[&str] = &[
    "src/account_abstraction",
    "src/ai",
    "src/bns",
    "src/budlumxyz",
    "src/consensus",
    "src/cross_domain",
    "src/data_market",
    "src/domain",
    "src/education_domain",
    "src/execution",
    "src/object_layer",
    "src/privacy",
    "src/registry",
    "src/settlement",
    "src/socialfi",
    "src/tokenomics",
    "src/unification",
];

/// Files that write key material, never module data.
const KEY_MATERIAL: &[&str] = &["src/consensus/ldf/work_key.rs"];

const STORE_CALLS: &[&str] = &[
    "sled::",
    "rocksdb::",
    "redb::",
    "fs::write(",
    "File::create",
    "OpenOptions::new",
    "create_dir_all",
];

const BLOB_FIELDS: &[&str] = &[
    "content",
    "content_bytes",
    "raw_content",
    "blob",
    "blob_bytes",
    "file",
    "file_bytes",
    "object_bytes",
    "data_bytes",
    "body_bytes",
    "media",
    "image",
    "video",
    "audio",
    "weights",
    "model_weights",
    "dataset",
];

const BLOB_TYPES: &[&str] = &["Vec<u8>", "bytes::Bytes", "Bytes"];

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "tests") {
                walk(&p, out);
            }
        } else if p.extension().is_some_and(|e| e == "rs") {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name != "tests.rs" && !name.ends_with("_tests.rs") {
                out.push(p);
            }
        }
    }
}

/// The production part of a source file: everything before its test module.
fn production(text: &str) -> &str {
    let mut offset = 0;
    let mut lines = text.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]"
            && lines
                .peek()
                .is_some_and(|next| next.trim_start().starts_with("mod "))
        {
            return text.get(..offset).unwrap_or(text);
        }
        offset += line.len();
    }
    text
}

/// A field line `pub name: Vec<u8>` (any visibility) with a blob name.
fn blob_field(line: &str) -> Option<&'static str> {
    let mut rest = line.trim_start();
    if let Some(after) = rest.strip_prefix("pub") {
        rest = after.trim_start();
        if let Some(after) = rest.strip_prefix('(') {
            rest = after.split_once(')').map_or("", |(_, r)| r).trim_start();
        }
    }
    let (name, ty) = rest.split_once(':')?;
    let ty = ty.trim().trim_end_matches(',').trim();
    let field = BLOB_FIELDS.iter().find(|f| **f == name.trim())?;
    BLOB_TYPES.contains(&ty).then_some(*field)
}

fn findings(root: &Path) -> String {
    let mut files = Vec::new();
    for dir in MODULE_DIRS {
        walk(&root.join(dir), &mut files);
    }
    let mut out = String::new();
    for path in files {
        let rel = path
            .strip_prefix(root)
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let code = production(&text);
        if !KEY_MATERIAL.contains(&rel.as_str()) {
            for call in STORE_CALLS {
                if code.contains(call) {
                    let _ = writeln!(out, "  {rel}: opens a store of its own (`{call}`)");
                }
            }
        }
        // A protobuf message (`#[derive(.., Message)]`, prost) is a wire
        // codec for another chain's transaction, never module state: its
        // fields are what the foreign format names them.
        let mut wire_derive = false;
        let mut in_wire = false;
        for (n, line) in code.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.starts_with("#[derive(") {
                wire_derive = trimmed.contains("Message");
                continue;
            }
            if trimmed.starts_with("pub struct ") || trimmed.starts_with("struct ") {
                in_wire = wire_derive && !trimmed.ends_with(';');
                wire_derive = false;
                continue;
            }
            if line.starts_with('}') {
                in_wire = false;
                continue;
            }
            if in_wire {
                continue;
            }
            if let Some(field) = blob_field(line) {
                let _ = writeln!(
                    out,
                    "  {rel}:{}: field `{field}` keeps a byte payload in module state",
                    n + 1
                );
            }
        }
    }
    out
}

/// Run the gate.
///
/// # Errors
///
/// A finding, as a sentence.
pub fn run(root: &Path) -> Result<String, String> {
    // A module that moved is a module nobody scans.
    let gone: Vec<&str> = MODULE_DIRS
        .iter()
        .copied()
        .filter(|dir| !root.join(dir).is_dir())
        .collect();
    if !gone.is_empty() {
        return Err(format!(
            "FAIL: no such module directory: {}. Name the module's new place in MODULE_DIRS.",
            gone.join(", ")
        ));
    }
    let found = findings(root);
    if !found.is_empty() {
        return Err(format!(
            "FAIL: a module keeps data of its own:\n{found}\n  \
             Large data goes to B.U.D.; module state keeps its 32-byte commitment."
        ));
    }
    Ok(format!(
        "no private blob store OK: {} module directories keep no store and no byte payload of their own",
        MODULE_DIRS.len()
    ))
}

/// The canary: a clean module passes; a module file write, a database
/// handle and a byte payload field each fail; a test module is not scanned.
///
/// # Errors
///
/// When the gate does not behave.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-no-blob-store")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };
        for module in MODULE_DIRS {
            std::fs::create_dir_all(dir.join(module)).map_err(|e| e.to_string())?;
        }
        put(
            "src/socialfi/post.rs",
            "pub struct Post {\n    pub commitment: [u8; 32],\n}\n\n#[cfg(test)]\nmod tests {\n    fn f() { std::fs::write(\"x\", b\"\").ok(); }\n}\n",
        )?;
        run(&dir).map_err(|e| format!("canary: a clean module failed: {e}"))?;
        put(
            "src/socialfi/post.rs",
            "pub fn save(b: &[u8]) { let _ = std::fs::write(\"post.bin\", b); }\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a module file write passed"));
        }
        let moved = dir.join("src/ai");
        std::fs::remove_dir(&moved).map_err(|e| e.to_string())?;
        if !run(&dir).is_err_and(|e| e.contains("src/ai")) {
            return Err(String::from("canary: a module that moved was not missed"));
        }
        std::fs::create_dir(&moved).map_err(|e| e.to_string())?;
        put(
            "src/socialfi/post.rs",
            "pub fn open() { let _ = sled::open(\"posts\"); }\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a module database passed"));
        }
        put(
            "src/socialfi/post.rs",
            "pub struct Post {\n    pub(crate) content: Vec<u8>,\n}\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a byte payload field passed"));
        }
        put(
            "src/socialfi/post.rs",
            "#[derive(Clone, PartialEq, Message)]\npub struct TxRaw {\n    pub body_bytes: Vec<u8>,\n}\n",
        )?;
        run(&dir).map_err(|e| format!("canary: a protobuf wire message failed: {e}"))?;
        put(
            "src/socialfi/post.rs",
            "#[derive(Clone, PartialEq, Message)]\npub struct TxRaw {\n    pub body_bytes: Vec<u8>,\n}\n\n#[derive(Clone)]\npub struct Post {\n    pub body_bytes: Vec<u8>,\n}\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: a byte payload after a wire message passed",
            ));
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "no-private-blob-store canary OK: a file write, a database and a byte payload field each failed; a test module and a wire message were not scanned.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_private_blob_store_gate_catches_a_module_store() {
        assert!(super::self_test().is_ok(), "{:?}", super::self_test());
    }
}
