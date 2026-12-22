//! Every public value of a `BudAir` proof has a stated binding, and the
//! statement is true of the source.
//!
//! Gate code: `K-PUBLIC-INPUTS-ARE-BOUND`. A finding or a document that names this code resolves here.
//!
//! `PUBLIC_INPUT_BINDINGS` in `budzero/bud-proof/src/plonky3_air.rs` gives
//! each public value index one of three bindings. `TraceConstrained` says a
//! constraint of the AIR relates the value to the trace, and names the
//! expression. `VerifierRecomputed` says the verifier computes the value
//! itself, and names the comparison. `TranscriptOnly` says the proof proves
//! nothing about the value, and has to say why that is acceptable.
//!
//! A public value nobody constrains is the defect this closes: `trace_len`
//! was one, and a proof stated any length it liked. The table makes the
//! binding of every index a claim, and this gate makes the claim checkable:
//!
//! * the rows cover `0..NUM_PUBLIC_VALUES` once, in order;
//! * the anchor of a `TraceConstrained` row is in the AIR, outside comments
//!   and string literals, so the table cannot vouch for itself;
//! * the anchor of a `VerifierRecomputed` row is in the verifier;
//! * a `TranscriptOnly` row has no anchor and a reason.

use std::fmt::Write as _;
use std::path::Path;

use super::rust_literals;

const AIR: &str = "budzero/bud-proof/src/plonky3_air.rs";
const VERIFIER: &str = "budzero/bud-proof/src/plonky3_prover.rs";

#[derive(Debug, PartialEq, Eq)]
struct Row {
    name: String,
    first: usize,
    len: usize,
    binding: String,
    anchor: String,
    note: String,
}

/// The value of a `key: "..."` field inside one row, with `\` line
/// continuations folded.
fn string_field(row: &str, key: &str) -> Option<String> {
    let at = row.find(&format!("{key}:"))?;
    let rest = &row[at + key.len() + 1..];
    let open = rest.find('"')?;
    let mut out = String::new();
    let mut chars = rest[open + 1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('\n') => {
                    // a continuation swallows the indentation of the next line
                    let mut peek = chars.clone();
                    while let Some(n) = peek.next() {
                        if n.is_whitespace() {
                            chars = peek.clone();
                        } else {
                            break;
                        }
                    }
                }
                Some(other) => out.push(other),
                None => return None,
            },
            other => out.push(other),
        }
    }
    None
}

fn number_field(row: &str, key: &str) -> Option<usize> {
    let at = row.find(&format!("{key}:"))?;
    let rest = row[at + key.len() + 1..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn binding_field(row: &str) -> Option<String> {
    let marker = "PublicInputBinding::";
    let at = row.find(marker)?;
    let name: String = row[at + marker.len()..]
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The rows of the table, in source order.
fn table_rows(src: &str) -> Result<Vec<Row>, String> {
    let start = src
        .find("pub const PUBLIC_INPUT_BINDINGS")
        .ok_or_else(|| String::from("PUBLIC_INPUT_BINDINGS is not in the AIR"))?;
    let body = &src[start..];
    let end = body
        .find("\n];")
        .ok_or_else(|| String::from("PUBLIC_INPUT_BINDINGS has no end"))?;
    let body = &body[..end];
    let mut rows = Vec::new();
    for chunk in body.split("PublicInputRow {").skip(1) {
        let row = Row {
            name: string_field(chunk, "name")
                .ok_or_else(|| String::from("a row of the table has no name"))?,
            first: number_field(chunk, "first")
                .ok_or_else(|| String::from("a row of the table has no first index"))?,
            len: number_field(chunk, "len")
                .ok_or_else(|| String::from("a row of the table has no length"))?,
            binding: binding_field(chunk)
                .ok_or_else(|| String::from("a row of the table has no binding"))?,
            anchor: string_field(chunk, "anchor")
                .ok_or_else(|| String::from("a row of the table has no anchor field"))?,
            note: string_field(chunk, "note")
                .ok_or_else(|| String::from("a row of the table has no note"))?,
        };
        rows.push(row);
    }
    Ok(rows)
}

fn public_value_count(src: &str) -> Option<usize> {
    let marker = "pub const NUM_PUBLIC_VALUES: usize =";
    let at = src.find(marker)?;
    let digits: String = src[at + marker.len()..]
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn squeeze(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// # Errors
///
/// Returns the list of violated claims.
/// The problems of one table row against the AIR and the verifier.
fn check_row(row: &Row, air_code: &str, verifier_code: &str, problems: &mut Vec<String>) {
    let anchor = squeeze(&row.anchor);
    match row.binding.as_str() {
        "TraceConstrained" => {
            if anchor.is_empty() || !anchor.contains("public_inputs[") {
                problems.push(format!(
                    "`{}` is TraceConstrained and its anchor names no `public_inputs[..]` \
                     expression.",
                    row.name
                ));
            } else if !air_code.contains(&anchor) {
                problems.push(format!(
                    "`{}` is TraceConstrained by `{}`, and that expression is not in the \
                     AIR. Either the constraint was removed, and the public value is now \
                     whatever the prover states, or the table is out of date.",
                    row.name, row.anchor
                ));
            }
        }
        "VerifierRecomputed" => {
            if anchor.is_empty() || !verifier_code.contains(&anchor) {
                problems.push(format!(
                    "`{}` is VerifierRecomputed by `{}`, and the verifier has no such \
                     comparison.",
                    row.name, row.anchor
                ));
            }
        }
        "TranscriptOnly" => {
            if !anchor.is_empty() {
                problems.push(format!(
                    "`{}` is TranscriptOnly and names an anchor. A value some constraint \
                     binds is not transcript only.",
                    row.name
                ));
            }
            if row.note.trim().len() < 20 {
                problems.push(format!(
                    "`{}` is TranscriptOnly with no reason. The proof proves nothing about \
                     this value; the row has to say why a consumer can live with that.",
                    row.name
                ));
            }
        }
        other => problems.push(format!(
            "`{}` has the binding `{other}`, which this gate does not know.",
            row.name
        )),
    }
}

pub fn run(root: &Path) -> Result<String, String> {
    let read = |rel: &str| -> Result<String, String> {
        let f = root.join(rel);
        if !f.is_file() {
            return Err(format!("no {rel} at {}", f.display()));
        }
        std::fs::read_to_string(&f).map_err(|e| e.to_string())
    };
    let air = read(AIR)?;
    let verifier = read(VERIFIER)?;
    let rows = table_rows(&air)?;
    let count = public_value_count(&air)
        .ok_or_else(|| String::from("NUM_PUBLIC_VALUES is not in the AIR"))?;
    // Comments and literals are blanked: a row's own anchor string, or a
    // comment that quotes the constraint, is not the constraint.
    let air_code = squeeze(&rust_literals::scrub(&air));
    let verifier_code = squeeze(&rust_literals::scrub(&verifier));

    let mut problems: Vec<String> = Vec::new();
    let mut next = 0usize;
    for row in &rows {
        if row.first != next {
            problems.push(format!(
                "`{}` starts at public value {} and the row before it ends at {next}. \
                 The table has to cover every index once, in order.",
                row.name, row.first
            ));
        }
        if row.len == 0 {
            problems.push(format!("`{}` covers no public value.", row.name));
        }
        next = row.first + row.len;
        check_row(row, &air_code, &verifier_code, &mut problems);
    }
    if next != count {
        problems.push(format!(
            "the table covers public values 0..{next} and the AIR has {count}. A public value \
             without a row is a value nobody decided how to bind."
        ));
    }
    if rows.is_empty() {
        return Err(String::from("gate checked nothing"));
    }
    if !problems.is_empty() {
        let mut msg = String::new();
        for p in &problems {
            writeln!(msg, "FAIL: {p}").expect("writing to a String cannot fail");
        }
        return Err(msg);
    }
    let constrained = rows
        .iter()
        .filter(|r| r.binding == "TraceConstrained")
        .count();
    Ok(format!(
        "public inputs OK: {} fields cover {count} public values, {constrained} trace constrained",
        rows.len()
    ))
}

const GOOD_AIR: &str = r#"pub const NUM_PUBLIC_VALUES: usize = 4;
pub const PUBLIC_INPUT_BINDINGS: &[PublicInputRow] = &[
    PublicInputRow {
        name: "a",
        first: 0,
        len: 1,
        binding: PublicInputBinding::TraceConstrained,
        anchor: "cur[COL_A].into() - public_inputs[0].into()",
        note: "first row",
    },
    PublicInputRow {
        name: "program",
        first: 1,
        len: 2,
        binding: PublicInputBinding::VerifierRecomputed,
        anchor: "computed != expected.program_hash",
        note: "the verifier hashes the program",
    },
    PublicInputRow {
        name: "label",
        first: 3,
        len: 1,
        binding: PublicInputBinding::TranscriptOnly,
        anchor: "",
        note: "no program reads it and the consumer \
               compares it",
    },
];
fn eval() {
    builder
        .when_first_row()
        .assert_zero(cur[COL_A].into() - public_inputs[0].into());
}
"#;

const GOOD_VERIFIER: &str =
    "fn verify() {\n    if computed != expected.program_hash {\n        return;\n    }\n}\n";

fn fixture_verdict(air: &str, verifier: &str) -> Result<Result<String, String>, String> {
    let dir = rust_literals::exclusive_scratch_dir("budlum-gates-pi")?;
    let src = dir.join("budzero/bud-proof/src");
    std::fs::create_dir_all(&src).map_err(|e| e.to_string())?;
    std::fs::write(src.join("plonky3_air.rs"), air).map_err(|e| e.to_string())?;
    std::fs::write(src.join("plonky3_prover.rs"), verifier).map_err(|e| e.to_string())?;
    let verdict = run(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(verdict)
}

/// # Errors
///
/// Returns a finding when a defect fixture passes.
pub fn self_test() -> Result<String, String> {
    if let Err(e) = fixture_verdict(GOOD_AIR, GOOD_VERIFIER)? {
        return Err(format!("canary: a true table was refused: {e}"));
    }
    let defects: [(&str, String, String); 5] = [
        (
            "a removed constraint",
            GOOD_AIR.replace(
                ".assert_zero(cur[COL_A].into() - public_inputs[0].into());",
                ".assert_zero(cur[COL_A].into());",
            ),
            GOOD_VERIFIER.to_string(),
        ),
        (
            "a constraint that survives only as a comment",
            GOOD_AIR.replace(
                "    builder\n        .when_first_row()\n        .assert_zero(cur[COL_A].into() - public_inputs[0].into());",
                "    // builder.when_first_row().assert_zero(cur[COL_A].into() - public_inputs[0].into());",
            ),
            GOOD_VERIFIER.to_string(),
        ),
        (
            "a public value without a row",
            GOOD_AIR.replace("NUM_PUBLIC_VALUES: usize = 4;", "NUM_PUBLIC_VALUES: usize = 5;"),
            GOOD_VERIFIER.to_string(),
        ),
        (
            "a verifier that stopped comparing",
            GOOD_AIR.to_string(),
            GOOD_VERIFIER.replace("computed != expected.program_hash", "false"),
        ),
        (
            "a transcript-only row with no reason",
            GOOD_AIR.replace(
                "no program reads it and the consumer \\\n               compares it",
                "",
            ),
            GOOD_VERIFIER.to_string(),
        ),
    ];
    for (what, air, verifier) in &defects {
        if air == GOOD_AIR && verifier == GOOD_VERIFIER {
            return Err(format!("canary: the fixture for {what} changed nothing"));
        }
        if fixture_verdict(air, verifier)?.is_ok() {
            return Err(format!("canary: {what} passed"));
        }
    }
    Ok(String::from(
        "public inputs canary OK: a true table PASSes; a removed constraint, a commented-out \
         constraint, an uncovered index, a missing verifier comparison and an unexplained \
         transcript-only row FAIL.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_read_with_continuations_folded() {
        let rows = table_rows(GOOD_AIR).expect("rows");
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[2].note,
            "no program reads it and the consumer compares it"
        );
        assert_eq!(rows[1].first, 1);
        assert_eq!(rows[1].len, 2);
        assert_eq!(rows[0].binding, "TraceConstrained");
    }

    #[test]
    fn the_canary_holds() {
        self_test().expect("self test");
    }
}
