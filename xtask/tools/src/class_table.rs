//! `class-table`: write or check `crates/bud-core/src/class_table.rs`, the failures each
//! durability class tolerates at every holder count.

use crate::class_rule::{faults, AIMS, MOST_HOLDERS};
use std::fmt::Write as _;
use std::path::Path;

/// Where the table lives, from the repository root.
const TABLE: &str = "crates/bud-core/src/class_table.rs";

/// The numbers of every class, as the rule makes them.
fn rows() -> Vec<Vec<u32>> {
    std::thread::scope(|scope| {
        let running: Vec<_> = AIMS
            .iter()
            .map(|aim| {
                scope.spawn(move || {
                    (0..=MOST_HOLDERS)
                        .map(|n| if n < 4 { 0 } else { faults(n, aim) })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        running
            .into_iter()
            .map(|r| r.join().unwrap_or_default())
            .collect()
    })
}

/// The numbers written in `text`, one list a class.
fn read(text: &str) -> Vec<Vec<u32>> {
    let body = text.split_once("= [").map_or("", |(_, body)| body);
    body.split(']')
        .map(|row| {
            row.split(|c: char| !c.is_ascii_digit())
                .filter_map(|n| n.parse().ok())
                .collect::<Vec<u32>>()
        })
        .filter(|row| !row.is_empty())
        .collect()
}

/// The file's text for `rows`, laid out as rustfmt keeps it.
fn text(rows: &[Vec<u32>]) -> String {
    let mut out = format!(
        "//! Full holders of a segment that may vanish, by class and holder count.\n\
         //!\n\
         //! Written by `budlum-tools class-table --write`; the rule is in\n\
         //! `xtask/tools/src/class_rule.rs`. The chain reads the numbers and never\n\
         //! computes them.\n\n\
         /// `CLASS_F[class][n]`: the failures a class tolerates among `n` Full\n\
         /// holders, for `n` from 4 to 1 024. The first four entries stay unused.\n\
         #[rustfmt::skip]\n\
         pub const CLASS_F: [[u16; {}]; {}] = [\n",
        MOST_HOLDERS + 1,
        rows.len()
    );
    for (aim, row) in AIMS.iter().zip(rows) {
        let _ = writeln!(out, "    // {}", aim.name);
        out.push_str("    [\n");
        for line in row.chunks(16) {
            let line: Vec<String> = line.iter().map(ToString::to_string).collect();
            let _ = writeln!(out, "        {},", line.join(", "));
        }
        out.push_str("    ],\n");
    }
    out.push_str("];\n");
    out
}

/// Run `class-table [--write]`: write the table, or check the committed one.
///
/// # Errors
///
/// An unreadable file, or a table the rule does not make.
pub fn run(root: &Path, args: &[&str]) -> Result<String, String> {
    let path = root.join(TABLE);
    let rows = rows();
    if args.contains(&"--write") {
        std::fs::write(&path, text(&rows)).map_err(|e| format!("{TABLE}: {e}"))?;
        return Ok(format!("wrote {TABLE}"));
    }
    let committed = std::fs::read_to_string(&path).map_err(|e| format!("{TABLE}: {e}"))?;
    if read(&committed) != rows {
        return Err(format!(
            "{TABLE} is not what the rule makes; run `budlum-tools class-table --write`"
        ));
    }
    Ok(format!("{TABLE} OK: {} classes", rows.len()))
}

/// Self-test: the numbers the directive names, and a table with one number
/// changed is refused.
///
/// # Errors
///
/// When a number or the canary does not behave.
pub fn self_test() -> Result<String, String> {
    for (n, want) in [
        (128, [42, 25, 16]),
        (256, [66, 38, 24]),
        (512, [106, 59, 36]),
        (1_024, [177, 97, 57]),
    ] {
        let got: Vec<u32> = AIMS.iter().map(|aim| faults(n, aim)).collect();
        if got != want {
            return Err(format!("n = {n}: {got:?}, not {want:?}"));
        }
    }
    let rows = vec![vec![0, 1, 2], vec![0, 1, 1], vec![0, 0, 1]];
    let written = text(&rows);
    if read(&written) != rows {
        return Err(String::from("a written table does not read back"));
    }
    if read(&written.replacen("0, 1, 2", "0, 1, 3", 1)) == rows {
        return Err(String::from("canary: a changed number passed"));
    }
    Ok(String::from(
        "class-table canary OK: the published numbers come out and a changed one is seen.",
    ))
}
