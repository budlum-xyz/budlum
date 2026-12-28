//! The measuring corpus: its list, its files, and one measured row.

use bud_qrv::found::nearest_first;
use bud_qrv::video::{content_frames, Care, Object};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub type Failed = Box<dyn Error>;

/// One file of the list.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub class: String,
    pub bytes: u64,
    pub sha256: String,
    pub source: String,
    pub license: String,
    /// The path in this repository, for a file that is part of it.
    pub tree: Option<String>,
}

/// The repository's root.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Read `benches/qrv_corpus.toml`: `[[file]]` tables of strings and numbers.
pub fn list(text: &str) -> Result<Vec<Entry>, Failed> {
    let mut rows: Vec<BTreeMap<String, String>> = Vec::new();
    for (n, line) in (1..).zip(text.lines()) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[file]]" {
            rows.push(BTreeMap::new());
            continue;
        }
        let bad = || format!("line {n} is neither a file nor one of its fields");
        let (key, value) = line.split_once(" = ").ok_or_else(bad)?;
        let value = match value.strip_prefix('"') {
            Some(v) => v.strip_suffix('"').ok_or_else(bad)?.replace("\\\"", "\""),
            None => value.to_owned(),
        };
        let row = rows.last_mut().ok_or_else(bad)?;
        if row.insert(key.to_owned(), value).is_some() {
            return Err(format!("line {n} says `{key}` twice").into());
        }
    }
    rows.into_iter()
        .map(|mut r| {
            let name = r.remove("name").ok_or("a file without a name")?;
            let mut must = |f: &str| r.remove(f).ok_or_else(|| format!("{name}: no `{f}`"));
            Ok(Entry {
                class: must("class")?,
                bytes: must("bytes")?.parse()?,
                sha256: must("sha256")?,
                source: must("source")?,
                license: must("license")?,
                tree: must("tree").ok(),
                name,
            })
        })
        .collect()
}

pub fn listed() -> Result<Vec<Entry>, Failed> {
    list(&std::fs::read_to_string(
        root().join("benches/qrv_corpus.toml"),
    )?)
}

impl Entry {
    /// The file, held to its length and digest; `None` when it is not here.
    pub fn read(&self, dir: Option<&Path>) -> Result<Option<Vec<u8>>, Failed> {
        let path = match (&self.tree, dir) {
            (Some(tree), _) => root().join(tree),
            (None, Some(dir)) => dir.join(&self.name),
            (None, None) => return Ok(None),
        };
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if bytes.len() as u64 != self.bytes || digest != self.sha256 {
            return Err(format!("{} is another file than the list's", self.name).into());
        }
        Ok(Some(bytes))
    }
}

/// What one file, or the files of one class, came to.
#[derive(Debug, Clone, Copy, Default)]
pub struct Row {
    pub files: usize,
    pub bytes: usize,
    pub stored: usize,
    /// Symbols of the content's own QR video: the content, scene by scene.
    pub plain_codes: usize,
    /// Symbols of what is stored.
    pub codes: usize,
    pub write: f64,
    pub read: f64,
}

fn drop_of(before: usize, after: usize) -> f64 {
    100.0 - 100.0 * after as f64 / before.max(1) as f64
}

impl Row {
    pub fn add(&mut self, other: &Self) {
        self.files += other.files;
        self.bytes += other.bytes;
        self.stored += other.stored;
        self.plain_codes += other.plain_codes;
        self.codes += other.codes;
        self.write += other.write;
        self.read += other.read;
    }
}

/// Store `content` beside `known`, let go of it, rebuild it from the symbols
/// alone and compare. An error is a content that did not come back.
pub fn measure(content: &[u8], known: &[&[u8]], threads: usize) -> Result<Row, Failed> {
    let care = |checked, closed| Care {
        checked,
        closed,
        threads,
        ..Care::default()
    };
    let near = nearest_first(content, known);
    let clock = Instant::now();
    let mut last: Failed = "no way of writing it".into();
    for care in [care(false, false), care(true, false), care(false, true)] {
        let made = Object::make_wide(content, &near, care)?;
        let (frames, stored) = (made.frames(), made.to_bytes().len());
        drop(made);
        let write = clock.elapsed().as_secs_f64();
        let clock = Instant::now();
        let back = Object::from_frames(frames.iter().map(Vec::as_slice))
            .and_then(|mut o| o.open_wide(known, threads));
        match back {
            Ok(back) if back == content => {
                return Ok(Row {
                    files: 1,
                    bytes: content.len(),
                    stored,
                    plain_codes: content_frames(content).len(),
                    codes: frames.len(),
                    write,
                    read: clock.elapsed().as_secs_f64(),
                })
            }
            Ok(_) => last = "it came back as another content".into(),
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

/// The rows as a table. The two drops stand side by side: against the QR
/// video of the file, by symbols, and against the file, by bytes.
pub fn table(rows: &[(String, Row)]) -> String {
    let mut out = String::from(
        "| Content | Files | File, bytes | Stored, bytes | Symbols of the file | Symbols stored | \
         Drop against its QR video, % | Drop against the file, % | Write, s | Read, s |\n\
         |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    for (name, r) in rows {
        let _ = writeln!(
            out,
            "| {name} | {} | {} | {} | {} | {} | {:.2} | {:.2} | {:.2} | {:.2} |",
            r.files,
            r.bytes,
            r.stored,
            r.plain_codes,
            r.codes,
            drop_of(r.plain_codes, r.codes),
            drop_of(r.bytes, r.stored),
            r.write,
            r.read,
        );
    }
    out
}

/// Contents nobody can shorten, or that are broken: made from `whole`.
pub fn hard(whole: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let cipher: Vec<u8> = std::iter::repeat_with(|| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 56) as u8
    })
    .take(whole.len().min(1 << 20))
    .collect();
    let mut broken = whole.to_vec();
    let n = broken.len();
    for i in [n / 3, n / 2, n / 4 * 3] {
        if let Some(b) = broken.get_mut(i) {
            *b ^= 0x5a;
        }
    }
    let cut = whole.get(..n / 2).unwrap_or_default().to_vec();
    vec![
        ("an encrypted file", cipher),
        ("a broken file", broken),
        ("a file cut short", cut),
    ]
}

/// A stored ZIP of `files`.
pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut index) = (Vec::new(), Vec::new());
    for (name, bytes) in files {
        let crc = !bytes.iter().fold(!0u32, |c, b| {
            (0..8).fold(c ^ u32::from(*b), |c, _| {
                (c >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(c & 1))
            })
        });
        let at = (out.len() as u32).to_le_bytes();
        let len = (bytes.len() as u32).to_le_bytes();
        let mut row = vec![20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x5b];
        row.extend(crc.to_le_bytes());
        row.extend(len);
        row.extend(len);
        row.extend((name.len() as u16).to_le_bytes());
        row.extend([0, 0]);
        out.extend(b"PK\x03\x04");
        out.extend(&row);
        out.extend(name.as_bytes());
        out.extend(*bytes);
        index.extend(b"PK\x01\x02\x14\x00");
        index.extend(&row);
        index.extend([0; 10]);
        index.extend(at);
        index.extend(name.as_bytes());
    }
    let at = (out.len() as u32).to_le_bytes();
    let count = (files.len() as u16).to_le_bytes();
    out.extend(&index);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend(count);
    out.extend(count);
    out.extend((index.len() as u32).to_le_bytes());
    out.extend(at);
    out.extend([0, 0]);
    out
}

/// What stands in B.U.D. already, in pairs made from `whole`: the content,
/// and what a later one is of it.
pub fn beside(whole: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let half = whole.len() / 2;
    let mut edited = whole.get(..half).unwrap_or_default().to_vec();
    edited.extend(b"a line somebody added in the middle\n");
    edited.extend(whole.get(half..).unwrap_or_default());
    let inner = zip(&[("known", whole)]);
    vec![
        ("the same file again", whole.to_vec()),
        (
            "its second half",
            whole.get(half..).unwrap_or_default().to_vec(),
        ),
        ("its next version", edited),
        (
            "it in a package of a package",
            zip(&[("inner.zip", &inner)]),
        ),
    ]
}
