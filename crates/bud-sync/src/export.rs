//! `bud export`: every file and the whole journal as a tar archive, which
//! any computer opens.
//!
//! `files/` holds what stands under its name, `versions/` what was written
//! over or lies in the bin, `about.json` what an import knew of a picture,
//! and `journal.json` says when each was written
//! and by which device.

use crate::about::About;
use crate::is_own;
use bud_circle::circle::{Circle, CircleError};
use bud_circle::shelf::Kit;
use bud_core::circle_book::{Fate, Row};
use serde_json::json;
use std::collections::BTreeSet;
use std::io::{self, Write};

/// Why an export stopped.
///
/// Convenience: the refusal of `export`, which `crates/bud-home/src/deeds.rs`
/// calls.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// The circle.
    #[error(transparent)]
    Circle(#[from] CircleError),
    /// The archive.
    #[error("the archive: {0}")]
    Archive(#[from] io::Error),
}

/// What an export holds.
///
/// Convenience: what `export` returns; `crates/bud-home/src/deeds.rs` tells
/// it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Exported {
    /// Files under their names.
    pub files: usize,
    /// Older versions.
    pub versions: usize,
}

/// A name an archive may carry: nothing in it leads out of the place it is
/// opened in.
fn tame(name: &str) -> String {
    name.split('/')
        .map(|part| match part {
            "" | "." | ".." => "_".to_owned(),
            part => part
                .chars()
                .map(|c| {
                    if c.is_control() || matches!(c, '\\' | ':') {
                        '_'
                    } else {
                        c
                    }
                })
                .collect(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn append(
    tar: &mut tar::Builder<impl Write>,
    name: &str,
    time: u64,
    body: &[u8],
) -> io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(body.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(time);
    tar.append_data(&mut header, name, body)
}

fn line(row: &Row, path: Option<&str>) -> serde_json::Value {
    let v = &row.version;
    let fate = match row.fate {
        Fate::Kept => "kept",
        Fate::Binned(_) => "in the bin",
        Fate::Gone(_) => "deleted",
    };
    json!({
        "name": v.name,
        "kind": v.kind,
        "file": hex::encode(v.file),
        "version": hex::encode(v.version),
        "over": v.over.iter().map(hex::encode).collect::<Vec<_>>(),
        "sha256": hex::encode(v.digest),
        "bytes": v.len,
        "changed": v.time,
        "written": v.said,
        "device": row.device,
        "is": fate,
        "path": path,
    })
}

/// Writes the archive to `out`.
///
/// # Errors
///
/// [`ExportError`].
pub fn export(
    kit: &mut Kit<'_>,
    circle: &mut Circle,
    out: impl Write,
) -> Result<Exported, ExportError> {
    circle.sync(kit)?;
    let files = circle.files();
    let mut tar = tar::Builder::new(out);
    let mut done = Exported::default();
    let mut taken = BTreeSet::new();
    let mut journal = Vec::new();
    for (name, row) in files.named() {
        if is_own(&row.version.kind) {
            continue;
        }
        let content = circle.read(kit, &row.version.version)?;
        let mut path = format!("files/{}", tame(&name));
        while !taken.insert(path.clone()) {
            path.push('_');
        }
        append(&mut tar, &path, row.version.time, &content)?;
        journal.push(line(row, Some(&path)));
        done.files = done.files.saturating_add(1);
    }
    let standing: BTreeSet<_> = files.standing().map(|r| r.version.version).collect();
    for row in files.rows() {
        if is_own(&row.version.kind) || standing.contains(&row.version.version) {
            continue;
        }
        if matches!(row.fate, Fate::Gone(_)) {
            journal.push(line(row, None));
            continue;
        }
        let content = circle.read(kit, &row.version.version)?;
        let short: String = hex::encode(row.version.version).chars().take(8).collect();
        let path = format!(
            "versions/{}/{}-{short}",
            tame(&row.version.name),
            row.version.said
        );
        append(&mut tar, &path, row.version.time, &content)?;
        journal.push(line(row, Some(&path)));
        done.versions = done.versions.saturating_add(1);
    }
    let about = serde_json::to_vec_pretty(&About::all(kit, circle)?).map_err(io::Error::other)?;
    append(&mut tar, "about.json", kit.now, &about)?;
    let journal = serde_json::to_vec_pretty(&journal).map_err(io::Error::other)?;
    append(&mut tar, "journal.json", kit.now, &journal)?;
    tar.into_inner()?.flush()?;
    Ok(done)
}
