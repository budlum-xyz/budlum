//! Collections: files written one after another, each as a QR video that
//! leans on the nearest of those before it.
//!
//! The members of a collection are members of volumes. What a volume stores
//! of one is either its content or a QR video of it; the volume's manifest
//! says which, and names what the video leans on by the SHA-256 of the
//! stored bytes. A volume that is compacted moves its members, and those
//! names stay right.
//!
//! Every sixty-fourth member stands alone, no row of videos is longer than
//! the chain allows between objects, and what a cold reader plays before a
//! member stays within the same read budget (`bud.refs`).

use super::film::{film_name, Cover, FilmName, MAX_SOURCES};
use super::film_process::{digest, Machine};
use super::ids::ObjectKey;
use super::params::RefParams;
use super::reference::traces::TraceIndex;
use bud_codec::jpeg::copy::Look;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Every member of this many stands alone.
const WHOLE_EVERY: u64 = 64;
/// Members a reader plays before one, at most.
const MOST_BENEATH: usize = 256;

type Digest = [u8; 32];

/// How a volume stores one member.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Kept {
    /// SHA-256 of the content, in hex.
    pub content: String,
    /// SHA-256 of the stored bytes before any seal, in hex: the content's
    /// own when it is stored as it is.
    pub stored: String,
    /// The stored bytes of what its video leans on, by the same digest, in
    /// the order the video's cover names them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

impl Kept {
    /// Whether the stored bytes are a QR video.
    #[must_use]
    pub fn is_film(&self) -> bool {
        self.content != self.stored
    }
}

/// One member as the writer leaves it.
#[derive(Debug, Clone)]
pub struct Written {
    /// What the volume stores.
    pub stored: Vec<u8>,
    /// Its line for the manifest.
    pub kept: Kept,
}

/// A member later ones may lean on.
struct Known {
    path: PathBuf,
    name: FilmName,
    len: u64,
    row: u32,
    /// Everything played before it, by its place.
    beneath: BTreeSet<usize>,
}

/// Writes a collection member by member.
pub struct Writer<'m> {
    machine: &'m Machine,
    dir: PathBuf,
    refs: RefParams,
    traces: TraceIndex,
    known: Vec<Known>,
    at: BTreeMap<Digest, usize>,
    written: u64,
}

#[derive(serde::Deserialize)]
struct LeftBehind {
    traces: Vec<String>,
    looks: Vec<String>,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn unhex(text: &str) -> Result<Digest, String> {
    hex::decode(text)
        .ok()
        .and_then(|b| Digest::try_from(b).ok())
        .ok_or_else(|| format!("`{text}` is no digest"))
}

impl<'m> Writer<'m> {
    /// A writer whose spools stand in `dir`, which the caller removes.
    #[must_use]
    pub fn new(machine: &'m Machine, dir: &Path, refs: RefParams) -> Self {
        Self {
            machine,
            dir: dir.to_path_buf(),
            refs,
            traces: TraceIndex::default(),
            known: Vec::new(),
            at: BTreeMap::new(),
            written: 0,
        }
    }

    /// A member that stands already: later ones may lean on it.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or its line is broken.
    pub fn stands(&mut self, content: &Path, stored_len: u64, kept: &Kept) -> Result<(), String> {
        let sources = kept
            .sources
            .iter()
            .map(|s| Ok(self.at.get(&unhex(s)?).copied()))
            .collect::<Result<Vec<_>, String>>()?;
        self.written += 1;
        // One that leans on what is not at hand cannot be leaned on.
        let Some(sources) = sources.into_iter().collect::<Option<Vec<usize>>>() else {
            return Ok(());
        };
        self.know(content, unhex(&kept.stored)?, stored_len, &sources)
    }

    fn know(
        &mut self,
        path: &Path,
        stored: Digest,
        len: u64,
        sources: &[usize],
    ) -> Result<(), String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let (mut row, mut beneath) = (0, BTreeSet::new());
        for (i, k) in sources
            .iter()
            .filter_map(|i| Some((*i, self.known.get(*i)?)))
        {
            row = row.max(k.row.saturating_add(1));
            beneath.extend(k.beneath.iter().copied());
            beneath.insert(i);
        }
        let (traces, looks) = self.left_behind(path, bytes.len() as u64);
        self.traces.add(stored, traces, looks);
        self.at.entry(stored).or_insert(self.known.len());
        self.known.push(Known {
            path: path.to_path_buf(),
            name: film_name(&bytes),
            len,
            row,
            beneath,
        });
        Ok(())
    }

    /// What `path` is found by. Nothing when the machine says nothing: the
    /// member is then leaned on by none.
    fn left_behind(&self, path: &Path, len: u64) -> (Vec<u64>, Vec<Look>) {
        let out = self.dir.join("traces");
        let left: Option<LeftBehind> = self
            .machine
            .traces(path, len, &out)
            .ok()
            .and_then(|()| serde_json::from_slice(&std::fs::read(&out).ok()?).ok());
        let Some(left) = left else {
            return (Vec::new(), Vec::new());
        };
        let traces = left.traces.iter();
        let looks = left.looks.iter();
        (
            traces
                .filter_map(|t| u64::from_str_radix(t, 16).ok())
                .collect(),
            looks
                .filter_map(|l| Look::from_bytes(&hex::decode(l).ok()?.try_into().ok()?))
                .collect(),
        )
    }

    /// The nearest members before a content of `len` bytes that it may lean
    /// on, the nearest first.
    fn near(&self, path: &Path, len: u64) -> Vec<usize> {
        let (traces, looks) = self.left_behind(path, len);
        let mut left = self.refs.read_budget(len);
        let mut beneath: BTreeSet<usize> = BTreeSet::new();
        let mut out = Vec::new();
        for key in self.traces.near(traces, &looks) {
            if out.len() == MAX_SOURCES {
                break;
            }
            let Some((i, k)) = self
                .at
                .get(&key)
                .and_then(|i| Some((*i, self.known.get(*i)?)))
            else {
                continue;
            };
            let new: BTreeSet<usize> = k
                .beneath
                .iter()
                .copied()
                .chain([i])
                .filter(|b| !beneath.contains(b))
                .collect();
            let cold: u64 = new
                .iter()
                .filter_map(|b| self.known.get(*b))
                .map(|k| k.len)
                .sum();
            if k.row >= self.refs.chain_max_differences
                || beneath.len() + new.len() > MOST_BENEATH
                || cold > left
                || out
                    .iter()
                    .any(|o: &usize| self.known.get(*o).is_some_and(|o| o.name == k.name))
            {
                continue;
            }
            left -= cold;
            beneath.extend(new);
            out.push(i);
        }
        out
    }

    /// Write the content in the file `content`, which stays where it is as
    /// long as the writer.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or the machine fails in a way that is no
    /// answer. A content that does not come back from its video, or is no
    /// shorter as one, is stored as it is.
    pub fn write(&mut self, content: &Path) -> Result<Written, String> {
        let len = std::fs::metadata(content)
            .map_err(|e| format!("{}: {e}", content.display()))?
            .len();
        let whole = self.written.is_multiple_of(WHOLE_EVERY);
        let near = if whole {
            Vec::new()
        } else {
            self.near(content, len)
        };
        let film = self.dir.join("film");
        let files: Vec<PathBuf> = near
            .iter()
            .filter_map(|i| self.known.get(*i))
            .map(|k| k.path.clone())
            .collect();
        let made = self.machine.write(content, &files, &film).map_err(text)?;
        let id = hex::encode(digest(content).map_err(text)?);
        let as_film = match made {
            Some(_) => Some(std::fs::read(&film).map_err(text)?),
            None => None,
        };
        let (written, sources) = match as_film.filter(|f| (f.len() as u64) < len) {
            Some(stored) => {
                let cover = Cover::read(&stored).map_err(text)?;
                let sources = cover
                    .sources
                    .iter()
                    .map(|name| {
                        near.iter()
                            .copied()
                            .find(|i| self.known.get(*i).is_some_and(|k| k.name == *name))
                            .ok_or("the video leans on a content nobody gave it")
                    })
                    .collect::<Result<Vec<usize>, _>>()?;
                let named: BTreeMap<usize, &Digest> =
                    self.at.iter().map(|(d, i)| (*i, d)).collect();
                let kept = Kept {
                    content: id,
                    stored: hex::encode(digest(&film).map_err(text)?),
                    sources: sources
                        .iter()
                        .filter_map(|i| named.get(i))
                        .map(hex::encode)
                        .collect(),
                };
                (Written { stored, kept }, sources)
            }
            None => {
                let stored = std::fs::read(content).map_err(text)?;
                let kept = Kept {
                    stored: id.clone(),
                    content: id,
                    sources: Vec::new(),
                };
                (Written { stored, kept }, Vec::new())
            }
        };
        self.written += 1;
        let stored = unhex(&written.kept.stored)?;
        self.know(content, stored, written.stored.len() as u64, &sources)?;
        Ok(written)
    }
}

/// Reads members of a collection, playing what each leans on once.
pub struct Reader<'m> {
    machine: Option<&'m Machine>,
    dir: PathBuf,
    played: BTreeMap<Digest, PathBuf>,
}

/// Finds a member by the digest of its stored bytes: the bytes and the line
/// of that member, or of the one its content was written again as.
///
/// Convenience: what `content` takes from `src/bin/support/storage_cli.rs`.
pub(crate) type Find<'f> = dyn FnMut(&ObjectKey) -> Result<(Vec<u8>, Kept), String> + 'f;

impl<'m> Reader<'m> {
    /// A reader whose spools stand in `dir`, which the caller removes.
    #[must_use]
    pub fn new(machine: Option<&'m Machine>, dir: &Path) -> Self {
        Self {
            machine,
            dir: dir.to_path_buf(),
            played: BTreeMap::new(),
        }
    }

    /// The content of the member stored as `stored`, in a file.
    ///
    /// # Errors
    ///
    /// A member it leans on is gone, a row without an end, or bytes that are
    /// not what the manifest says.
    pub fn content(&mut self, stored: &Digest, find: &mut Find<'_>) -> Result<PathBuf, String> {
        self.at(stored, find, 0)
    }

    fn at(&mut self, stored: &Digest, find: &mut Find<'_>, row: u64) -> Result<PathBuf, String> {
        if let Some(path) = self.played.get(stored) {
            return Ok(path.clone());
        }
        if row > WHOLE_EVERY {
            return Err("the collection's row of videos has no end".into());
        }
        let (bytes, kept) = find(stored)?;
        let name = hex::encode(stored);
        let raw = self.dir.join(format!("stored-{name}"));
        std::fs::write(&raw, &bytes).map_err(text)?;
        // A member written again keeps its content under other bytes; what
        // leans on it asks for the content, and its video checks it.
        if hex::encode(digest(&raw).map_err(text)?) != kept.stored {
            return Err(format!("the member {name} is other bytes"));
        }
        let path = if kept.is_film() {
            let machine = self
                .machine
                .ok_or("the member is a QR video and the machine is not installed")?;
            let cover = Cover::read(&bytes).map_err(text)?;
            let mut files = Vec::new();
            for source in &kept.sources {
                files.push(self.at(&unhex(source)?, find, row + 1)?);
            }
            let out = self.dir.join(format!("content-{name}"));
            machine.play(&raw, cover.len, &files, &out).map_err(text)?;
            let _ = std::fs::remove_file(&raw);
            out
        } else {
            raw
        };
        if digest(&path).map_err(text)? != unhex(&kept.content)? {
            return Err(format!("the member {name} plays another content"));
        }
        self.played.insert(*stored, path.clone());
        Ok(path)
    }
}
