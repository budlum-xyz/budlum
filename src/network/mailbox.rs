//! Envelopes a validator keeps for devices that are off.
//!
//! A tag names a box for one day. An envelope is a file under the day it
//! came, so the thirty days end by deleting one directory. The node knows no
//! owner of a tag, no sender and no content.

use crate::bud::mailbox::{is_envelope, DAY_SECS, KEPT_DAYS};
use crate::core::hash::hash_fields_bytes;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

/// The most bytes all envelopes take: 8 GiB.
const MAX_BYTES: u64 = 8 << 30;
/// The most bytes one peer hands in a day.
const PEER_DAY_BYTES: u64 = 512 << 20;
/// The most envelopes at one tag; a tag lives a day.
const MAX_AT_TAG: usize = 4_096;
/// The most bytes of envelopes one answer carries.
const PAGE_BYTES: usize = 600 << 10;

/// The envelopes of a node.
#[derive(Debug)]
pub struct Mailbox {
    dir: PathBuf,
    /// By tag and name: the day it came and its length.
    kept: BTreeMap<([u8; 32], String), (u64, u64)>,
    bytes: u64,
    swept: u64,
    /// What each peer handed in today.
    today: (u64, BTreeMap<Vec<u8>, u64>),
}

fn name_parts(name: &str) -> Option<([u8; 32], String)> {
    let (tag, rest) = name.split_once('-')?;
    let mut out = [0; 32];
    hex::decode_to_slice(tag, &mut out).ok()?;
    Some((out, rest.to_owned()))
}

impl Mailbox {
    /// Takes up what `dir` holds, and makes it when it is not there.
    ///
    /// # Errors
    ///
    /// The directory cannot be made or read.
    pub fn open(dir: &Path, now: u64) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut all = Self {
            dir: dir.to_path_buf(),
            kept: BTreeMap::new(),
            bytes: 0,
            swept: 0,
            today: (0, BTreeMap::new()),
        };
        for day in std::fs::read_dir(dir)? {
            let day = day?;
            let Some(number) = day.file_name().to_str().and_then(|d| d.parse::<u64>().ok()) else {
                continue;
            };
            for file in std::fs::read_dir(day.path())? {
                let file = file?;
                let Some(name) = file.file_name().to_str().and_then(name_parts) else {
                    continue;
                };
                let len = file.metadata()?.len();
                all.bytes = all.bytes.saturating_add(len);
                all.kept.insert(name, (number, len));
            }
        }
        all.sweep(now / DAY_SECS);
        Ok(all)
    }

    fn path(&self, tag: &[u8; 32], name: &str, day: u64) -> PathBuf {
        self.dir
            .join(day.to_string())
            .join(format!("{}-{name}", hex::encode(tag)))
    }

    /// Deletes what came more than thirty days before `day`.
    fn sweep(&mut self, day: u64) {
        if self.swept == day {
            return;
        }
        self.swept = day;
        let over = |came: u64| came.saturating_add(KEPT_DAYS) < day;
        let (mut days, mut freed) = (std::collections::BTreeSet::new(), 0u64);
        self.kept.retain(|_, (came, len)| {
            let gone = over(*came);
            if gone {
                days.insert(*came);
                freed = freed.saturating_add(*len);
            }
            !gone
        });
        self.bytes = self.bytes.saturating_sub(freed);
        for came in days {
            if let Err(e) = std::fs::remove_dir_all(self.dir.join(came.to_string())) {
                tracing::warn!("a day of the mailbox is not deleted: {e}");
            }
        }
    }

    /// Keeps an envelope at `tag`. The same one twice is kept once.
    ///
    /// # Errors
    ///
    /// Bytes of another length, a full store, and a peer that hands in too
    /// much.
    pub fn keep(
        &mut self,
        from: Vec<u8>,
        tag: &[u8; 32],
        envelope: &[u8],
        now: u64,
    ) -> Result<(), String> {
        if !is_envelope(envelope) {
            return Err("not an envelope".into());
        }
        let day = now / DAY_SECS;
        self.sweep(day);
        let len = envelope.len() as u64;
        if self.today.0 != day {
            self.today = (day, BTreeMap::new());
        }
        let used = self.today.1.get(&from).copied().unwrap_or(0);
        if used.saturating_add(len) > PEER_DAY_BYTES {
            return Err("this peer has handed in its day's envelopes".into());
        }
        if self.bytes.saturating_add(len) > MAX_BYTES {
            return Err("the mailbox is full".into());
        }
        let digest = hash_fields_bytes(&[b"BDLM_MAILBOX_NAME_V1", envelope]);
        let short = hex::encode(digest.get(..12).unwrap_or(&digest));
        let at_tag = self.kept.range((*tag, String::new())..);
        let names: Vec<&String> = at_tag
            .take_while(|((t, _), _)| t == tag)
            .map(|((_, name), _)| name)
            .collect();
        if names.iter().any(|name| name.ends_with(&short)) {
            return Ok(());
        }
        if names.len() >= MAX_AT_TAG {
            return Err("the box is full for the day".into());
        }
        // Names sort by the time they came, so a reader asks for the later.
        let name = format!("{now:012}-{short}");
        let path = self.path(tag, &name, day);
        let write = || -> io::Result<()> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&path, envelope)
        };
        write().map_err(|e| {
            tracing::error!("an envelope is not kept: {e}");
            String::from("the envelope was not kept")
        })?;
        self.today.1.insert(from, used.saturating_add(len));
        self.bytes = self.bytes.saturating_add(len);
        self.kept.insert((*tag, name), (day, len));
        Ok(())
    }

    /// The envelopes at `tag` that came after the one named `after`, as many
    /// as one answer carries, and whether there are more.
    ///
    /// # Errors
    ///
    /// A file cannot be read.
    pub fn waiting(&self, tag: &[u8; 32], after: &str, now: u64) -> Result<Value, String> {
        let (mut out, mut size, mut more) = (Vec::new(), 0usize, false);
        let day = now / DAY_SECS;
        for ((t, name), (came, len)) in self.kept.range((*tag, after.to_owned())..) {
            if t != tag {
                break;
            }
            if name.as_str() <= after || came.saturating_add(KEPT_DAYS) < day {
                continue;
            }
            let len = usize::try_from(*len).unwrap_or(usize::MAX);
            size = size.saturating_add(len);
            if size > PAGE_BYTES {
                more = true;
                break;
            }
            let bytes = std::fs::read(self.path(tag, name, *came))
                .map_err(|_| String::from("an envelope cannot be read"))?;
            out.push(json!({ "name": name, "envelope": hex::encode(bytes) }));
        }
        Ok(json!({ "envelopes": out, "more": more }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::mailbox::{BoxKey, ENVELOPE_SIZES};

    #[test]
    fn an_envelope_waits_thirty_days_for_an_absent_device() {
        let dir = tempfile::tempdir().unwrap();
        let key = BoxKey([5; 32]);
        let (day, start) = (20_000, 20_000 * DAY_SECS + 100);
        let envelope = key.seal(day, b"come home").unwrap();
        let mut mail = Mailbox::open(dir.path(), start).unwrap();
        mail.keep(vec![1], &key.tag(day), &envelope, start).unwrap();
        mail.keep(vec![2], &key.tag(day), &envelope, start + 9)
            .unwrap();
        // The node restarts; the phone comes back after thirty days.
        drop(mail);
        let back = start + KEPT_DAYS * DAY_SECS;
        let mut mail = Mailbox::open(dir.path(), back).unwrap();
        let answer = mail.waiting(&key.tag(day), "", back).unwrap();
        let all = answer["envelopes"].as_array().unwrap();
        assert_eq!(all.len(), 1, "the same envelope is kept once");
        let bytes = hex::decode(all[0]["envelope"].as_str().unwrap()).unwrap();
        assert_eq!(key.open(day, &bytes).unwrap(), b"come home");
        let after = all[0]["name"].as_str().unwrap();
        let rest = mail.waiting(&key.tag(day), after, back).unwrap();
        assert_eq!(rest, json!({ "envelopes": [], "more": false }));
        let none = mail.waiting(&key.tag(day + 1), "", back).unwrap();
        assert_eq!(none["envelopes"], json!([]));
        // A day later it is gone, file and all.
        let gone = back + DAY_SECS;
        mail.keep(
            vec![1],
            &key.tag(day + 31),
            &key.seal(day + 31, b"x").unwrap(),
            gone,
        )
        .unwrap();
        let late = mail.waiting(&key.tag(day), "", gone).unwrap();
        assert_eq!(late["envelopes"], json!([]));
        assert!(!dir.path().join(day.to_string()).exists());
    }

    #[test]
    fn a_long_box_is_read_in_pages() {
        let dir = tempfile::tempdir().unwrap();
        let mut mail = Mailbox::open(dir.path(), 0).unwrap();
        for i in 0..5u8 {
            let envelope = vec![i; ENVELOPE_SIZES[2]];
            mail.keep(vec![1], &[7; 32], &envelope, u64::from(i))
                .unwrap();
        }
        let (mut after, mut seen, mut pages) = (String::new(), 0, 0);
        loop {
            let page = mail.waiting(&[7; 32], &after, 9).unwrap();
            let all = page["envelopes"].as_array().unwrap();
            (seen, pages) = (seen + all.len(), pages + 1);
            after = all.last().unwrap()["name"].as_str().unwrap().to_owned();
            if page["more"] == json!(false) {
                break;
            }
        }
        assert_eq!((seen, pages), (5, 2));
        assert!(mail.keep(vec![1], &[7; 32], b"short", 9).is_err());
        mail.today.1.insert(vec![1], PEER_DAY_BYTES);
        let envelope = vec![9; ENVELOPE_SIZES[0]];
        assert!(mail.keep(vec![1], &[7; 32], &envelope, 9).is_err());
    }
}
