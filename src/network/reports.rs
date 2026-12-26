//! Reports people send to a validator about one file of a sealed volume.
//!
//! The network cannot read a sealed volume, so it judges nothing itself. A
//! report opens one file of it and proves that the volume holds it; what is
//! kept here has passed that check. The operator reads it and may decline
//! the volume (`DeclineContent`).

use crate::bud::report::Report;
use crate::core::hash::hash_fields_bytes;
use serde_json::Value;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const NAME_TAG: &[u8] = b"BDLM_NODE_REPORT_V1";
/// Reports kept until the operator takes them away.
const MOST: usize = 1_024;
/// Reports of one volume: more say nothing new.
const MOST_OF_ONE: usize = 8;

/// The reports of this node.
#[derive(Debug)]
pub struct ReportBox {
    dir: PathBuf,
}

impl ReportBox {
    /// Opens the box in `dir`.
    ///
    /// # Errors
    ///
    /// The directory cannot be made or read.
    pub fn open(dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        std::fs::read_dir(dir)?;
        Ok(Self {
            dir: dir.to_owned(),
        })
    }

    /// Keeps `report` when the volume whose `meta_commitment` the chain has
    /// holds the file in it. The same report twice is one.
    ///
    /// # Errors
    ///
    /// Why it is not kept.
    pub fn keep(&self, report: &Report, meta_commitment: &[u8; 32]) -> Result<(), String> {
        let item = report.check(meta_commitment).map_err(|e| e.to_string())?;
        let of = hex::encode(report.object);
        let name = hash_fields_bytes(&[NAME_TAG, &report.object, &item.state()]);
        let path = self.dir.join(format!("{of}-{}.json", hex::encode(name)));
        if path.exists() {
            return Ok(());
        }
        let (mut all, mut same) = (0usize, 0usize);
        for entry in std::fs::read_dir(&self.dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            all += 1;
            same += usize::from(entry.file_name().to_string_lossy().starts_with(&of));
        }
        if same >= MOST_OF_ONE {
            return Ok(());
        }
        if all >= MOST {
            return Err("this validator has as many reports as it keeps: try another".into());
        }
        let bytes = serde_json::to_vec(report).map_err(|e| e.to_string())?;
        let part = path.with_extension("part");
        let mut open = std::fs::OpenOptions::new();
        open.write(true).create(true).truncate(true).mode(0o600);
        open.open(&part)
            .and_then(|mut file| io::Write::write_all(&mut file, &bytes))
            .and_then(|()| std::fs::rename(&part, &path))
            .map_err(|e| e.to_string())
    }
}

/// The report in the parameters of `bud_reportContent`.
///
/// # Errors
///
/// They hold none.
pub fn asked(params: &mut Value) -> Result<Report, String> {
    let report = params.get_mut("report").map(Value::take);
    serde_json::from_value(report.unwrap_or_default()).map_err(|_| "no report".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::sealed_volume::BirthProof;

    #[test]
    fn a_report_the_volume_does_not_hold_is_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let kept = ReportBox::open(dir.path()).unwrap();
        let item = crate::bud::sealed_volume::Item {
            slot: 5,
            salt: [1; 16],
            kind: crate::bud::sealed_volume::item_kind::FILE,
            part: 0,
            parts: 1,
            digest: crate::bud::content_id::ContentId::public(b"x").digest,
            content_len: 1,
            owner: [2; 32],
            owner_blind: [3; 16],
            meta: Vec::new(),
            body: b"x".to_vec(),
        };
        let proof = BirthProof {
            binding: [1; 32],
            slot: item.slot,
            path: [[0; 32]; crate::bud::sealed_volume::DEPTH],
        };
        let report = Report::new(&item, [2; 32], proof, "why");
        assert!(kept.keep(&report, &[3; 32]).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
