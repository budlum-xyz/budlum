//! The B.U.D. state machine reads its parameters from the chain.
//!
//! Every number the storage state machine acts on - limits, the fee schedule,
//! audit windows and loss times, placement bounds, the repair space - comes
//! from the genesis file's `bud` set and changes only by governance. A
//! built-in testnet set reached from a consensus path would freeze those
//! numbers into the binary, and a fixed epoch count would freeze one epoch
//! length: on the testnet's 150-second epochs one day is 576 epochs, and the
//! same literal on any other epoch length is the wrong day.
//!
//! Forbidden on the B.U.D. consensus paths, in program code (comments, string
//! literals and test-only items are not program code):
//!
//! * the identifier `TESTNET_DEFAULT`, the name the built-in sets carried;
//! * the integer literal `576`, the testnet's epochs per day.
//!
//! Durations are written in seconds and turned into epochs by
//! `BudParams::epochs_for`. The reader is `syn`, so a match inside a comment or
//! a string is not a match; macro bodies are read token by token.

use std::path::{Path, PathBuf};

use syn::visit::Visit;
use syn::Attribute;

/// The directories on the B.U.D. consensus path.
const SCAN_DIRS: &[&str] = &["src/bud", "crates/bud-core/src"];

/// Files outside them that run the storage state machine: the account
/// state's epoch step, the genesis loader and the executor.
const SCAN_FILES: &[&str] = &[
    "src/core/account.rs",
    "src/chain/genesis.rs",
    "src/execution/executor.rs",
];

/// The identifier of the built-in sets.
fn forbidden_ident() -> String {
    ["TESTNET", "_", "DEFAULT"].concat()
}

/// The testnet's epochs per day, as an integer.
const FORBIDDEN_INT: u64 = 24 * 24;

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr.meta.require_list().is_ok_and(|list| {
                list.tokens
                    .to_string()
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|t| t == "test")
            })
    })
}

fn is_test_fn(attrs: &[Attribute]) -> bool {
    is_cfg_test(attrs)
        || attrs.iter().any(|attr| {
            attr.path()
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "test")
        })
}

/// The value of an integer literal's text, suffix and separators removed.
fn int_value(text: &str) -> Option<u64> {
    let digits: String = text
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '_')
        .filter(|c| *c != '_')
        .collect();
    if digits.is_empty() || text.starts_with("0x") || text.starts_with("0b") {
        return None;
    }
    digits.parse().ok()
}

struct Finder {
    path: String,
    ident: String,
    findings: Vec<String>,
}

impl Finder {
    fn report(&mut self, what: &str) {
        self.findings.push(format!("{}: {what}", self.path));
    }

    /// A macro body is a token stream `syn` does not parse into items: read
    /// it as text with its string literals removed, word by word.
    fn scan_macro_text(&mut self, text: &str) {
        let code = crate::gates::rust_literals::strip_rust_literals(text);
        for word in code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if word == self.ident {
                let what = format!("`{}` in a macro body", self.ident);
                self.report(&what);
            } else if word.starts_with(|c: char| c.is_ascii_digit())
                && int_value(word) == Some(FORBIDDEN_INT)
            {
                self.report("epochs-per-day literal in a macro body");
            }
        }
    }
}

impl<'ast> Visit<'ast> for Finder {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if is_cfg_test(&module.attrs) {
            return;
        }
        syn::visit::visit_item_mod(self, module);
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if is_test_fn(&function.attrs) {
            return;
        }
        syn::visit::visit_item_fn(self, function);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if is_test_fn(&function.attrs) {
            return;
        }
        syn::visit::visit_impl_item_fn(self, function);
    }

    fn visit_item_impl(&mut self, block: &'ast syn::ItemImpl) {
        if is_cfg_test(&block.attrs) {
            return;
        }
        syn::visit::visit_item_impl(self, block);
    }

    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        if *ident == self.ident.as_str() {
            let what = format!("`{}`", self.ident);
            self.report(&what);
        }
    }

    fn visit_lit_int(&mut self, literal: &'ast syn::LitInt) {
        // A hexadecimal literal is a code point or a mask, never a day.
        if int_value(&literal.to_string()) == Some(FORBIDDEN_INT) {
            self.report(
                "epochs-per-day literal: write the duration in seconds and convert it with `epochs_for`",
            );
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let text = mac.tokens.to_string();
        self.scan_macro_text(&text);
    }
}

fn skip_path(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component.as_os_str().to_string_lossy().as_ref(),
            "tests" | "benches" | "fuzz" | "examples" | "target" | ".git"
        )
    })
}

fn rust_files_under(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if skip_path(&path) {
            continue;
        }
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_dir() {
            rust_files_under(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !path
                .file_name()
                .is_some_and(|n| n == "tests.rs" || n.to_string_lossy().ends_with("_tests.rs"))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn scan_file(path: &Path, root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let source = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let file =
        syn::parse_file(&source).map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    let relative = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let mut finder = Finder {
        path: relative,
        ident: forbidden_ident(),
        findings: Vec::new(),
    };
    finder.visit_file(&file);
    findings.append(&mut finder.findings);
    Ok(())
}

/// Run the gate.
///
/// # Errors
///
/// Every built-in set or epochs-per-day literal on a B.U.D. consensus path.
pub fn run(root: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    for dir in SCAN_DIRS {
        let path = root.join(dir);
        if path.is_dir() {
            rust_files_under(&path, &mut files)?;
        }
    }
    for file in SCAN_FILES {
        let path = root.join(file);
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        return Err(String::from(
            "no B.U.D. consensus-path source was found; the gate would check nothing",
        ));
    }
    let mut findings = Vec::new();
    for path in &files {
        scan_file(path, root, &mut findings)?;
    }
    if findings.is_empty() {
        Ok(format!(
            "bud params from genesis OK: {} file(s), no built-in set and no epochs-per-day literal",
            files.len()
        ))
    } else {
        Err(format!(
            "FAIL: the B.U.D. consensus path reads a built-in parameter:\n  {}\n  \
             Read `BudParams` from the chain (genesis `bud`, governance) and write durations in seconds.",
            findings.join("\n  ")
        ))
    }
}

/// The canary: a built-in set or the literal in program code fails, in an
/// item and in a macro body; the same text in a comment, a string or a test
/// module passes.
///
/// # Errors
///
/// When the gate does not behave.
pub fn self_test() -> Result<String, String> {
    let dir =
        crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-bud-params-from-genesis")?;
    let result = (|| {
        let put = |body: &str| -> Result<(), String> {
            let p = dir.join("crates/bud-core/src/params.rs");
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };
        let ident = forbidden_ident();
        let int = FORBIDDEN_INT;
        put(&format!(
            "// {ident} and {int} in a comment\n\
             pub const DOC: &str = \"{ident} {int}\";\n\
             pub fn day(p: &P) -> u64 {{ p.epochs_for(86_400) }}\n\
             #[cfg(test)]\nmod tests {{ const A: u64 = {int}; fn b() {{ let _ = X::{ident}; }} }}\n"
        ))?;
        run(&dir).map_err(|e| format!("canary: a clean tree failed: {e}"))?;
        for bad in [
            format!("pub const EPOCHS_PER_DAY: u64 = {int};\n"),
            format!("pub const D: u64 = {int}_u64;\n"),
            format!("pub fn l() -> L {{ L::{ident} }}\n"),
            format!("pub fn m() {{ assert!(x == {int}); }}\n"),
            format!("pub fn n() {{ f!(L::{ident}); }}\n"),
        ] {
            put(&bad)?;
            if run(&dir).is_ok() {
                return Err(format!("canary: `{}` passed", bad.trim()));
            }
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result.map(|()| {
        String::from(
            "bud-params-from-genesis self-test OK: built-in sets and the literal fail in items and macros; comments, strings and tests pass",
        )
    })
}
