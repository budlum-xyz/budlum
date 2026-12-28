//! No security binding passes through a 64-bit intermediate.
//!
//! Gate code: `K-NO-64-BIT-BINDING`. A finding or a document that names this code resolves here.
//!
//! The `BudZero` audit (directive T4, finding F2/F3) found commitments,
//! nullifiers, Merkle nodes and sponges that were called 256-bit and were
//! chained through the 64-bit `Poseidon` output one limb pair at a time, so a
//! single 64-bit collision (about 2^32 work) collided the whole value. It also
//! found adapters that projected a 256-bit digest onto one or two 64-bit
//! statement slots. Each was moved onto the machine's four-lane hash
//! (`bud_vm::hash4`, `HashInit`/`HashAbsorb`/`HashSqueeze`) or onto the four
//! caller words of the statement.
//!
//! This gate keeps them there. In the files on the security path, outside
//! comments, string literals and `#[cfg(test)]` modules, it refuses:
//!
//! * a call of the single-lane compressions `poseidon4_hash(` or
//!   `poseidon4_hash4(`;
//! * a 63-bit mask `0x7FFF_FFFF_FFFF_FFFF`, the shape of a digest prefix
//!   used as a tag;
//! * a comparison of a proof's `inputs.sender` or `inputs.nonce` slot, the
//!   shape of a digest projected onto 64-bit statement slots;
//! * in the compiler, `Opcode::Poseidon` anywhere but the `poseidon(..)`
//!   built-in, which is where a `Map` slot used to come from.
//!
//! An exception is a file and a pattern with a reason; the reason is part of
//! the claim and a reviewer reads it.

use std::path::Path;

use super::rust_literals;

/// Files whose hashes are bindings a consumer relies on.
const SECURITY_PATH: &[&str] = &[
    "src/privacy/private_transfer_v1.rs",
    "src/privacy/submit.rs",
    "src/aggregation/domain_finality.rs",
    "src/aggregation/universal_light_proof.rs",
    "src/cross_domain/external/stark_validity_rollup.rs",
    "src/cross_domain/external/mina_recursive.rs",
    "src/cross_domain/external/heterogeneous_multiprover.rs",
    "src/cross_domain/external/zkvm_proof.rs",
    "budzero/bud-proof/src/hiding.rs",
    "budzero/bud-vm/src/private_transfer.rs",
];

/// The compiler file whose `Opcode::Poseidon` uses are counted.
const COMPILER: &str = "budzero/bud-compiler/src/codegen.rs";

/// Uses of `Opcode::Poseidon` the compiler may emit: the `poseidon(..)`
/// built-in, a 64-bit hash the program asked for by name.
const COMPILER_POSEIDON_USES: usize = 1;

const PATTERNS: &[(&str, &str)] = &[
    (
        "poseidon4_hash(",
        "a single-lane 64-bit Poseidon compression",
    ),
    (
        "poseidon4_hash4(",
        "a single-lane 64-bit Poseidon compression",
    ),
    (
        "0x7FFF_FFFF_FFFF_FFFF",
        "a 63-bit digest prefix used as a tag",
    ),
    (
        "inputs.sender!=",
        "a digest bound through the 64-bit sender slot",
    ),
    (
        "inputs.nonce!=",
        "a digest bound through the 64-bit nonce slot",
    ),
];

/// `(file, pattern, reason)`: a use the gate accepts, and why.
const EXCEPTIONS: &[(&str, &str, &str)] = &[(
    "src/privacy/submit.rs",
    "poseidon4_hash4(",
    "the field digests feed the YK1 to YK4 predicate proofs, and \
     bud_proof::predicates refuses every proof of those kinds \
     (ActivationClosed); the transfer itself is bound by the hiding STARK over \
     the 256-bit note hashes",
)];

/// The text of a file without comments, string literals, whitespace and
/// `#[cfg(test)]` modules.
fn production_code(text: &str) -> String {
    let scrubbed = rust_literals::scrub(text);
    let cut = scrubbed
        .find("#[cfg(test)]\nmod ")
        .unwrap_or(scrubbed.len());
    scrubbed[..cut]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Whether `pattern` occurs in `code`. A slot comparison against the
/// literal zero (`inputs.sender != 0`) requires the slot to be unused and
/// binds nothing, so it does not count.
fn found(code: &str, pattern: &str) -> bool {
    let needle: String = pattern.chars().filter(|c| !c.is_whitespace()).collect();
    code.match_indices(&needle).any(|(at, _)| {
        if !needle.ends_with("!=") {
            return true;
        }
        let rest = &code[at + needle.len()..];
        let zero_literal = rest.starts_with('0')
            && !rest[1..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == 'x');
        !zero_literal
    })
}

fn excepted(file: &str, pattern: &str) -> bool {
    EXCEPTIONS
        .iter()
        .any(|(f, p, reason)| *f == file && *p == pattern && !reason.is_empty())
}

/// # Errors
///
/// Returns every 64-bit binding found on the security path.
pub fn run(root: &Path) -> Result<String, String> {
    let mut problems: Vec<String> = Vec::new();
    for file in SECURITY_PATH {
        let path = root.join(file);
        if !path.is_file() {
            problems.push(format!("{file} is on the security path and is missing"));
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let code = production_code(&text);
        for (pattern, what) in PATTERNS {
            if found(&code, pattern) && !excepted(file, pattern) {
                problems.push(format!("{file}: `{pattern}` is {what}"));
            }
        }
    }
    let compiler = root.join(COMPILER);
    if compiler.is_file() {
        let text = std::fs::read_to_string(&compiler).map_err(|e| e.to_string())?;
        let uses = production_code(&text).matches("Opcode::Poseidon,").count();
        if uses > COMPILER_POSEIDON_USES {
            problems.push(format!(
                "{COMPILER} emits Opcode::Poseidon {uses} times; only the poseidon(..) \
                 built-in may, a Map slot comes from the 256-bit entry digest"
            ));
        }
    } else {
        problems.push(format!("{COMPILER} is missing"));
    }
    if problems.is_empty() {
        Ok(format!(
            "no 64-bit binding in {} security-path files and the compiler ({} exception)",
            SECURITY_PATH.len(),
            EXCEPTIONS.len()
        ))
    } else {
        Err(problems.join("\n"))
    }
}

fn fixture_verdict(file: &str, text: &str) -> Result<Result<String, String>, String> {
    let dir = rust_literals::exclusive_scratch_dir("budlum-gates-no64")?;
    for f in SECURITY_PATH.iter().chain(std::iter::once(&COMPILER)) {
        let p = dir.join(f);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = if *f == file {
            text.to_string()
        } else if *f == COMPILER {
            "fn g() { self.emit(Opcode::Poseidon, a, b, c, 0); }\n".to_string()
        } else {
            "fn f() -> [u64; 4] { bud_vm::hash4(1, &[2, 3]) }\n".to_string()
        };
        std::fs::write(&p, body).map_err(|e| e.to_string())?;
    }
    let verdict = run(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(verdict)
}

/// # Errors
///
/// Returns a finding when a defect fixture passes or a clean one fails.
pub fn self_test() -> Result<String, String> {
    let clean = "fn f() -> [u64; 4] { bud_vm::hash4(1, &[2, 3]) }\n\
                 // poseidon4_hash(a, b) in a comment is not a call\n\
                 #[cfg(test)]\nmod tests { fn t() { poseidon4_hash(1, 2); } }\n";
    if let Err(e) = fixture_verdict("src/privacy/private_transfer_v1.rs", clean)? {
        return Err(format!("canary: clean code was refused: {e}"));
    }
    let defects: [(&str, &str, &str); 5] = [
        (
            "a limb chain",
            "src/privacy/private_transfer_v1.rs",
            "fn c(a: u64, b: u64) -> u64 { bud_vm::poseidon4_hash(a, b) }\n",
        ),
        (
            "a 63-bit tag",
            "src/cross_domain/external/mina_recursive.rs",
            "fn t(x: u64) -> u64 { x & 0x7FFF_FFFF_FFFF_FFFF }\n",
        ),
        (
            "a digest in the sender slot",
            "src/cross_domain/external/stark_validity_rollup.rs",
            "fn v(ev: &E, s: u64) -> bool { ev.inputs.sender != s }\n",
        ),
        (
            "a second Poseidon in the compiler",
            COMPILER,
            "fn g() { self.emit(Opcode::Poseidon, a, b, c, 0); \
             self.emit(Opcode::Poseidon, d, e, f, 0); }\n",
        ),
        (
            "an exception for a pattern it does not name",
            "src/privacy/submit.rs",
            "fn s(x: u64) -> u64 { x & 0x7FFF_FFFF_FFFF_FFFF }\n",
        ),
    ];
    for (name, file, text) in defects {
        if fixture_verdict(file, text)?.is_ok() {
            return Err(format!("{name} passed the gate"));
        }
    }
    Ok(format!(
        "canary passed and {} defect fixtures refused",
        defects.len()
    ))
}
