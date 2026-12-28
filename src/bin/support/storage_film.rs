//! `bud storage put` and `get` of QR videos (codec 29).
//!
//! The machine runs as a process of its own ([`Machine`]). A public content
//! is written as its differences from the contents the network names as its
//! nearest, or from the version `--version-of` gives; a sealed one leans on
//! nothing but the wallet's own contents, for nothing outside the wallet may
//! be asked about it. The writer
//! lets go of the content and reads it back from the video before anything
//! is registered; one that does not come back is stored as it is.

use super::{
    create_private, parse_key, ContentKey, FileSource, ObjectKey, ObjectRecord, PipelineError,
    Session, SpacePlan, StreamUpload, TempFile, Value,
};
use budlum_core::bud::content_id::ContentIdKind;
use budlum_core::bud::fees::fee_bound;
use budlum_core::bud::film::{FilmHead, FilmName, MAX_FILM_CONTENT};
use budlum_core::bud::film_process::{cover_of, digest, Machine, Way};
use budlum_core::bud::limits::Profile;
use budlum_core::bud::stream::{
    held, view_object_reader_or_film, HeldFilm, MadeFilm, ObjectView, Reopen, Seen, SegmentFetch,
};
use budlum_core::bud::tx::BudTx;
use serde_json::json;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

/// Videos under videos a reader follows: a row of versions is at most so
/// long, and the chain holds every row to it.
const MAX_ROW: usize = 64;

/// What an upload asks of the machine.
#[derive(Debug, Clone, Default)]
pub(super) struct FilmHow {
    /// Store the content as the codec register codes it, never as a video.
    pub raw: bool,
    /// The object this content is the next version of.
    pub version_of: Option<ObjectKey>,
    /// Lean on nothing: somebody else is to open the content.
    pub alone: bool,
    /// Contents about to go: neither they nor what stands on them is leaned
    /// on.
    pub without: Vec<ObjectKey>,
}

/// A video the machine wrote and read back. Its file goes with it unless
/// the upload it belongs to is not delivered yet.
pub(super) struct Film {
    path: PathBuf,
    /// The objects it leans on, ascending: a sealed one's are told only in
    /// the catalog.
    pub sources: Vec<ObjectKey>,
    stays: bool,
}

impl Drop for Film {
    fn drop(&mut self) {
        if !self.stays {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// A source at hand: its object, its content in a file, its name.
pub(super) struct AtHand {
    pub key: ObjectKey,
    pub path: PathBuf,
    pub name: FilmName,
}

/// Whether a content of `len` bytes is one video.
pub(super) const fn fits(len: u64) -> bool {
    len > 0 && len <= MAX_FILM_CONTENT
}

impl Film {
    fn made(&self, sealed: bool) -> Result<MadeFilm<'_>, String> {
        let len = std::fs::metadata(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?
            .len();
        Ok(MadeFilm {
            file: held(self.path.clone()),
            len,
            // A sealed record tells none: the cover inside the seal does.
            sources: if sealed { &[] } else { &self.sources },
        })
    }

    /// The salt this video is sealed under in place of the content's.
    fn salt(&self, salt: [u8; 32]) -> Result<[u8; 32], String> {
        let film = digest(&self.path).map_err(|e| e.to_string())?;
        Ok(budlum_core::bud::film::film_salt(&salt, &film))
    }

    /// Keep the video until the shares of `object` are delivered.
    pub(super) fn keep_for(&self, s: &Session, object: &ObjectKey) -> Result<(), String> {
        let at = kept(s, object);
        if at == self.path {
            return Ok(());
        }
        drop(create_private(&at)?);
        std::fs::copy(&self.path, &at)
            .map(|_| ())
            .map_err(|e| format!("{}: {e}", at.display()))
    }

    /// The video `object` was registered as, when it still waits here.
    pub(super) fn waiting(s: &Session, object: &ObjectKey) -> Result<Option<Self>, String> {
        let path = kept(s, object);
        if !path.is_file() {
            return Ok(None);
        }
        let answer = s.object_of(object)?;
        let named = answer.get("bases").is_some_and(|b| !b.is_null());
        let sources = if named {
            s.map_bases(object)?
        } else {
            Vec::new()
        };
        Ok(Some(Self {
            path,
            sources,
            stays: true,
        }))
    }

    /// The upload of `source` as this video, public or sealed.
    pub(super) fn upload<'a>(
        &self,
        s: &Session,
        source: &'a dyn Reopen,
        sealing: Option<(ContentKey, [u8; 32])>,
        space: SpacePlan,
    ) -> Result<StreamUpload<'a>, String> {
        let sealed = sealing.is_some();
        let sealing = match sealing {
            Some((key, salt)) => Some((key, self.salt(salt)?)),
            None => None,
        };
        let up = StreamUpload::film(
            source,
            sealing,
            self.made(sealed)?,
            &Profile::P0,
            s.limits()?,
            space,
        )
        .and_then(|up| if sealed { up.padded(s.padding) } else { Ok(up) });
        up.map_err(|e| format!("the QR video: {e:?}"))
    }
}

/// The file a video of an upload stays in until its shares are delivered,
/// so `deliver` hands out the same bytes.
pub(super) fn kept(s: &Session, object: &ObjectKey) -> PathBuf {
    s.state_dir.join("films").join(hex::encode(object))
}

impl Session {
    /// The machine, when the chain takes its videos and it is installed.
    pub(super) fn machine(&self) -> Result<Option<&Machine>, String> {
        if let Some(found) = self.machine.get() {
            return Ok(found.as_ref());
        }
        let open = !self.film.raw && self.plan(1, super::Lifetime::Epochs(1))?.space.named;
        let found = if open {
            Machine::find()
                .inspect_err(|e| eprintln!("note: {e}; the content is stored without it"))
                .ok()
        } else {
            None
        };
        if found.is_none() && self.film.version_of.is_some() {
            return Err(
                "--version-of needs QR videos: the chain does not take them yet, or \
                        the machine is not installed"
                    .into(),
            );
        }
        Ok(self.machine.get_or_init(|| found).as_ref())
    }

    /// Content bytes one part of a long file holds: a video carries 1 GiB.
    pub(super) fn part_len(&self, sealed: bool) -> Result<u64, String> {
        let span = budlum_core::bud::composite::part_span(self.limits()?.max_object_bytes, sealed)
            .map_err(|e| e.to_string())?;
        Ok(if self.machine()?.is_some() {
            span.min(MAX_FILM_CONTENT)
        } else {
            span
        })
    }

    /// `source` coded for upload: as a QR video when the machine is at hand
    /// and the content comes back from it, else as [`super::code`] codes it.
    pub(super) fn code_best<'a>(
        &self,
        source: &'a FileSource,
        sealed_at: Option<(u32, u64)>,
        space: SpacePlan,
    ) -> Result<(StreamUpload<'a>, Option<Film>), String> {
        let film = match self.machine()?.filter(|_| fits(source.content_len())) {
            Some(machine) => {
                let mut hold = Vec::new();
                let near = if sealed_at.is_none() {
                    self.near(source, &mut hold)?
                } else {
                    self.near_own(source, &mut hold)?
                };
                self.film_of(machine, source.path(), &near)?
            }
            None => None,
        };
        let Some(film) = film else {
            let (visibility, path) = match sealed_at {
                Some(path) => (super::EntryVisibility::Sealed, path),
                None => (super::EntryVisibility::Public, (0, 0)),
            };
            return Ok((super::code(self, source, visibility, path, space)?, None));
        };
        let up = self.film_at(&film, source, sealed_at, space)?;
        Ok((up, Some(film)))
    }

    /// `film` as the upload of `source`, sealed at the wallet's path.
    pub(super) fn film_at<'a>(
        &self,
        film: &Film,
        source: &'a dyn Reopen,
        sealed_at: Option<(u32, u64)>,
        space: SpacePlan,
    ) -> Result<StreamUpload<'a>, String> {
        let sealing = match sealed_at {
            Some((device, index)) => {
                let reader = source.reopen().map_err(|e| e.to_string())?;
                let salt = self
                    .root
                    .seal_salt_stream(device, index, source.content_len(), reader)
                    .map_err(|e| e.to_string())?;
                let key = self.root.content_key(device, index);
                Some((key, self.padding.salt(salt)))
            }
            None => None,
        };
        film.upload(self, source, sealing, space)
    }

    /// The transaction that registers `stream`, and its fee. `film` names
    /// the sources of a public video.
    pub(super) fn registration(
        &self,
        stream: &StreamUpload<'_>,
        (record, roots): (&ObjectRecord, &[[u8; 32]]),
        film: Option<&Film>,
        lifetime_epochs: u64,
    ) -> Result<(BudTx, u64), String> {
        let epochs = super::Lifetime::Epochs(lifetime_epochs);
        let alone = self.plan(record.object_len, epochs)?.fee_atoms;
        if record.codec != bud_codec::QRV {
            return Ok((
                BudTx::RegisterObject {
                    record: record.clone(),
                    lifetime_epochs,
                    gateway: None,
                    max_fee: Some(fee_bound(alone)),
                    ticket: None,
                },
                alone,
            ));
        }
        let sources = film.map(|f| f.sources.clone()).unwrap_or_default();
        let fee = if sources.is_empty() {
            alone
        } else {
            let answer = self.call(
                "bud_storagePlan",
                json!({
                    "object_len": record.object_len,
                    "lifetime_epochs": lifetime_epochs,
                    "class": record.class.name(),
                    "film_sources": sources.iter().map(hex::encode).collect::<Vec<_>>(),
                }),
            )?;
            let read = |f: &str| {
                answer
                    .get("map_fees")
                    .and_then(|m| m.get(f))
                    .and_then(Value::as_u64)
                    .ok_or("the node does not price a QR video's sources")
            };
            read("storage")?
                .checked_add(read("extensions")?)
                .and_then(|n| n.checked_add(read("reference_share").ok()?))
                .ok_or("the fee does not fit")?
        };
        let head: FilmHead = stream
            .film_head(roots)
            .map_err(|e| format!("the QR video: {e:?}"))?;
        Ok((
            BudTx::RegisterFilm {
                record: record.clone(),
                sources,
                head,
                lifetime_epochs,
                max_fee: Some(fee_bound(fee)),
            },
            fee,
        ))
    }

    /// Write the file `content` as a QR video leaning on `near`. `None` when
    /// it does not come back or is no shorter than the content.
    pub(super) fn film_of(
        &self,
        machine: &Machine,
        content: &Path,
        near: &[AtHand],
    ) -> Result<Option<Film>, String> {
        let path = self
            .state_dir
            .join(format!(".bud-film-{}", std::process::id()));
        drop(create_private(&path)?);
        let guard = TempFile::new(&path);
        let files: Vec<PathBuf> = near.iter().map(|n| n.path.clone()).collect();
        let Some(way) = machine
            .write(content, &files, &path)
            .map_err(|e| e.to_string())?
        else {
            println!("the content does not come back from its QR video: stored as it is");
            return Ok(None);
        };
        let cover = cover_of(&path).map_err(|e| e.to_string())?;
        let mut sources = cover
            .sources
            .iter()
            .map(|name| {
                near.iter()
                    .find(|n| n.name == *name)
                    .map(|n| n.key)
                    .ok_or("the video leans on a content nobody gave it")
            })
            .collect::<Result<Vec<ObjectKey>, _>>()?;
        sources.sort_unstable();
        let len = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
        println!(
            "a QR video of {len} bytes, {} sources{}",
            sources.len(),
            if way == Way::Closed {
                ", its packages closed"
            } else {
                ""
            }
        );
        guard.keep();
        Ok(Some(Film {
            path,
            sources,
            stays: false,
        }))
    }

    /// The public contents a new one may lean on, each viewed into a file of
    /// `hold`: the version named by hand, or what the network finds by the
    /// content's sketch and traces. One that does not download is left out.
    pub(super) fn near(
        &self,
        source: &FileSource,
        hold: &mut Vec<TempFile>,
    ) -> Result<Vec<AtHand>, String> {
        let keys = match self.film.version_of {
            Some(key) => vec![key],
            None => self.nearest_public(source)?,
        };
        let mut left = self.refs_budget(source.content_len());
        let mut out = Vec::new();
        for key in keys {
            let Ok(Some((name, cold))) = self.can_stand(&key) else {
                if self.film.version_of.is_some() {
                    return Err(format!(
                        "{} cannot be leaned on: not a live public content with a name",
                        hex::encode(key)
                    ));
                }
                continue;
            };
            if cold > left {
                println!(
                    "{}: a cold reader would fetch too much, this one stands without it",
                    hex::encode(key)
                );
                continue;
            }
            let path = self.source_path(&key);
            let guard = TempFile::new(&path);
            if self.view_into(&key, None, &path).is_err() {
                continue;
            }
            left -= cold;
            hold.push(guard);
            out.push(AtHand { key, path, name });
        }
        Ok(out)
    }

    pub(super) fn source_path(&self, key: &ObjectKey) -> PathBuf {
        self.state_dir.join(format!(
            ".bud-source-{}-{}",
            hex::encode(key.get(..8).unwrap_or_default()),
            std::process::id()
        ))
    }

    /// What a reader of a content of `len` bytes may fetch besides it.
    pub(super) fn refs_budget(&self, len: u64) -> u64 {
        self.refs
            .get()
            .copied()
            .unwrap_or_default()
            .read_budget(len)
    }

    /// The name of `key` and the bytes a cold reader fetches for it, when it
    /// is a live public content a video may lean on with room for one more
    /// video above it.
    fn can_stand(&self, key: &ObjectKey) -> Result<Option<(FilmName, u64)>, String> {
        let answer = self.object_of(key)?;
        let film = answer.get("film");
        let read = |f: &str| film.and_then(|v| v.get(f)).and_then(Value::as_u64);
        let name = film
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| FilmName::try_from(b).ok());
        let live = answer.get("status").and_then(Value::as_str) == Some("live");
        let stands = film
            .and_then(|v| v.get("may_be_source"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let most = u64::from(
            self.refs
                .get()
                .copied()
                .unwrap_or_default()
                .chain_max_differences,
        );
        let room = read("row").is_some_and(|row| row < most);
        Ok(name
            .filter(|_| live && stands && room)
            .zip(read("cold_bytes")))
    }

    /// The name of this wallet's own object `key`, when a new video may lean
    /// on it without lengthening a full row.
    pub(super) fn stands_for_own(&self, key: &ObjectKey) -> Result<Option<FilmName>, String> {
        let answer = self.object_of(key)?;
        let film = answer.get("film");
        let row = film.and_then(|f| f.get("row")).and_then(Value::as_u64);
        let most = u64::from(
            self.refs
                .get()
                .copied()
                .unwrap_or_default()
                .chain_max_differences,
        );
        let cold = film
            .and_then(|f| f.get("cold_bytes"))
            .and_then(Value::as_u64);
        let budget = self.refs_budget(MAX_FILM_CONTENT);
        Ok(film
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| FilmName::try_from(b).ok())
            .filter(|_| row.is_some_and(|r| r < most) && cold.is_some_and(|c| c <= budget)))
    }

    pub(super) fn object_of(&self, key: &ObjectKey) -> Result<Value, String> {
        self.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(key) }),
        )
    }

    /// What the node's own index calls near: by traces where the machine is
    /// at hand, and by the sketch every record carries.
    fn nearest_public(&self, source: &FileSource) -> Result<Vec<ObjectKey>, String> {
        let mut out: Vec<ObjectKey> = Vec::new();
        let mut asked = Vec::new();
        if let Some(left) = self.left_behind(source) {
            asked.push(json!({ "traces": left.traces, "looks": left.looks }));
        }
        if let Some(sketch) = sketch_of(source)? {
            asked.push(json!({ "sketch": hex::encode(sketch.0) }));
        }
        for request in asked {
            // A node without the index answers an error: nothing is near.
            let Ok(answer) = self.call("bud_storageFindBase", request) else {
                continue;
            };
            for c in answer
                .get("candidates")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let key = c.get("object").and_then(Value::as_str).map(parse_key);
                if let Some(Ok(key)) = key {
                    if !out.contains(&key) {
                        out.push(key);
                    }
                }
            }
        }
        out.truncate(budlum_core::bud::film::MAX_SOURCES);
        Ok(out)
    }

    /// What a public content leaves behind for later ones to find it by.
    pub(super) fn left_behind(&self, source: &FileSource) -> Option<LeftBehind> {
        let machine = Machine::find().ok()?;
        let path = self
            .state_dir
            .join(format!(".bud-traces-{}", std::process::id()));
        drop(create_private(&path).ok()?);
        let _guard = TempFile::new(&path);
        machine
            .traces(source.path(), source.content_len(), &path)
            .ok()?;
        serde_json::from_slice(&std::fs::read(&path).ok()?).ok()
    }

    /// Tell the node how a delivered public content is found again. A node
    /// without the index is no failure.
    pub(super) fn leave_traces(&self, source: &FileSource, object: &ObjectKey) {
        if let Some(left) = self.left_behind(source) {
            let _ = self.call(
                "bud_storageOfferTraces",
                json!({
                    "object": hex::encode(object),
                    "traces": left.traces,
                    "looks": left.looks,
                }),
            );
        }
    }

    /// View an object that may be a QR video from what `fetch` answers. The
    /// bytes of a video go to a file and are played from there.
    pub(super) fn view_played<F>(
        &self,
        (object, record): (&ObjectKey, &ObjectRecord),
        key: Option<&ContentKey>,
        out: &mut dyn Write,
        mut fetch: F,
    ) -> Result<u64, String>
    where
        F: FnMut(u64) -> Result<SegmentFetch, String>,
    {
        if record.content_id.kind == ContentIdKind::Sealed && key.is_none() {
            return Err("this object is sealed: its key is needed".into());
        }
        let text = |e: PipelineError| format!("{e:?}");
        let mut view = ObjectView::new(record, key).map_err(text)?;
        // The first bytes say which it is; they wait here until then.
        let mut first = zeroize::Zeroizing::new(Vec::new());
        while view.is_film().is_none() {
            let Some(index) = view.wants() else { break };
            view.push(fetch(index)?, &mut *first).map_err(text)?;
        }
        if view.is_film() != Some(true) {
            out.write_all(&first).map_err(|e| e.to_string())?;
            drop(first);
            while let Some(index) = view.wants() {
                view.push(fetch(index)?, out).map_err(text)?;
            }
            return view.finish(out).map_err(text);
        }
        let film = Spool::new(self, "played", object)?;
        let held = {
            let mut w = std::io::BufWriter::new(film.write()?);
            w.write_all(&first).map_err(|e| e.to_string())?;
            while let Some(index) = view.wants() {
                view.push(fetch(index)?, &mut w).map_err(text)?;
            }
            let seen = view.finish_or_film(&mut w).map_err(text)?;
            w.flush().map_err(|e| e.to_string())?;
            seen
        };
        match held {
            Seen::Content(_) => Err("the object changed its codec".into()),
            Seen::Film(held) => self.play_held(record, *held, &film.0, out),
        }
    }

    /// [`Self::view_played`] from an object's bytes in a file.
    pub(super) fn view_played_file(
        &self,
        (object, record): (&ObjectKey, &ObjectRecord),
        key: Option<&ContentKey>,
        file: &mut std::fs::File,
        out: &mut dyn Write,
    ) -> Result<u64, String> {
        // A sealed object does not say its codec before it opens, and its
        // content is not written before it is known to be one.
        let spool = Spool::new(self, "played", object)?;
        file.rewind().map_err(|e| e.to_string())?;
        let seen = {
            let mut w = std::io::BufWriter::new(spool.write()?);
            let seen =
                view_object_reader_or_film(record, key, &mut std::io::BufReader::new(file), &mut w)
                    .map_err(|e| format!("{e:?}"))?;
            w.flush().map_err(|e| e.to_string())?;
            seen
        };
        match seen {
            Seen::Content(len) => {
                let mut r = std::fs::File::open(&spool.0).map_err(|e| e.to_string())?;
                std::io::copy(&mut r, out).map_err(|e| e.to_string())?;
                Ok(len)
            }
            Seen::Film(held) => self.play_held(record, *held, &spool.0, out),
        }
    }

    /// The files of the contents a public video leans on, each viewed once.
    fn sources_at_hand(
        &self,
        record: &ObjectRecord,
        named: &[FilmName],
        hold: &mut Vec<TempFile>,
    ) -> Result<Vec<PathBuf>, String> {
        if named.is_empty() {
            return Ok(Vec::new());
        }
        let mut keys = std::collections::BTreeMap::new();
        let bases = if record.reference.map.is_some() {
            self.map_bases(&record.commitment)?
        } else {
            // A sealed video names its sources inside its seal, and the
            // wallet's catalog says which objects they are. Nobody else is
            // asked: the names would tell what is under the seal.
            let view = self.load_catalog()?.0.view();
            let (_, sources) = view
                .leaning
                .get(&record.commitment)
                .filter(|(_, s)| s.len() == named.len())
                .ok_or("the video leans on contents this wallet's catalog does not list")?;
            for key in sources {
                keys.insert(*key, view.entries.get(key).and_then(|e| self.key_of(e)));
            }
            sources.clone()
        };
        let mut files = Vec::new();
        for key in bases {
            let path = self.source_path(&key);
            // A row of versions meets the same source more than once.
            if !path.is_file() {
                let guard = TempFile::new(&path);
                let content_key = keys.get(&key).and_then(Option::as_ref);
                self.view_into(&key, content_key, &path)?;
                hold.push(guard);
            }
            files.push(path);
        }
        Ok(files)
    }

    /// Draw the difference video of a public object in `dir`, `stack`
    /// symbols a picture.
    pub(super) fn draw_film(
        &self,
        object: &ObjectKey,
        stack: u8,
        dir: &Path,
    ) -> Result<(), String> {
        let (record, seg) = self.record_of(object)?;
        if record.codec != bud_codec::QRV {
            return Err("this object is no QR video: --broadcast draws its symbols".into());
        }
        let spool = Spool::new(self, "drawn", object)?;
        let mut w = std::io::BufWriter::new(spool.write()?);
        let seen = budlum_core::bud::stream::view_stream_or_film(&record, None, &mut w, |i| {
            self.fetch_segment(object, &seg, i).map_err(|e| {
                PipelineError::Fountain(budlum_core::bud::fountain::FountainError::Io(e))
            })
        })
        .map_err(|e| format!("{e:?}"))?;
        w.flush().map_err(|e| e.to_string())?;
        drop(w);
        let Seen::Film(held) = seen else {
            return Err("the object changed its codec".into());
        };
        let machine = Machine::find().map_err(|e| e.to_string())?;
        machine
            .draw(&spool.0, held.content_len, stack, dir)
            .map_err(|e| e.to_string())?;
        println!(
            "the QR video of {} in {}",
            hex::encode(object),
            dir.display()
        );
        Ok(())
    }

    /// Read a content back from the pictures of its difference video and
    /// hold it to the object's record. Only its sources come from a node.
    pub(super) fn play_pictures(
        &self,
        object: &ObjectKey,
        pictures: &Path,
        out: &Path,
    ) -> Result<(), String> {
        let (record, _) = self.record_of(object)?;
        if record.codec != bud_codec::QRV {
            return Err("this object is no QR video: --broadcast reads its symbols".into());
        }
        let machine = Machine::find().map_err(|e| e.to_string())?;
        let mut hold = Vec::new();
        let named = if record.reference.map.is_some() {
            vec![FilmName::default()]
        } else {
            Vec::new()
        };
        let files = self.sources_at_hand(&record, &named, &mut hold)?;
        let part = TempFile::new(&{
            let mut p = out.as_os_str().to_owned();
            p.push(".part");
            PathBuf::from(p)
        });
        let path = part.0.clone().ok_or("the output has no path")?;
        drop(create_private(&path)?);
        machine
            .play(pictures, record.content_id.len, &files, &path)
            .map_err(|e| e.to_string())?;
        let id = super::refs_put::public_id(&path)?;
        if id != record.content_id {
            return Err("the pictures play another content than the object's".into());
        }
        std::fs::rename(&path, out).map_err(|e| format!("{}: {e}", out.display()))?;
        part.keep();
        println!("{} bytes to {}", id.len, out.display());
        Ok(())
    }

    /// Play a video that came as text. What it leans on is found by name:
    /// in the wallet's catalog, or among the public contents of the network
    /// unless `expect` says that no node is asked. The video holds its own
    /// content; `expect` is the SHA-256 it must have as well.
    pub(super) fn play_text(
        &self,
        film: &Path,
        expect: Option<&ObjectKey>,
        out: &mut dyn Write,
    ) -> Result<u64, String> {
        let machine = Machine::find().map_err(|e| e.to_string())?;
        let cover = cover_of(film).map_err(|e| e.to_string())?;
        let mut hold = Vec::new();
        let mut files = Vec::new();
        for name in &cover.sources {
            if expect.is_some() {
                return Err(
                    "the video leans on other contents: import it without --offline".into(),
                );
            }
            for (key, content_key) in self.called(name)? {
                let path = self.source_path(&key);
                if !path.is_file() {
                    let guard = TempFile::new(&path);
                    self.view_into(&key, content_key.as_ref(), &path)?;
                    hold.push(guard);
                }
                files.push(path);
            }
        }
        let spool = Spool::new(self, "text", &[0; 32])?;
        machine
            .play(film, cover.len, &files, &spool.0)
            .map_err(|e| e.to_string())?;
        if let Some(expect) = expect {
            if digest(&spool.0).map_err(|e| e.to_string())? != *expect {
                return Err("the video plays another content than the expected one".into());
            }
        }
        let mut played = std::fs::File::open(&spool.0).map_err(|e| e.to_string())?;
        std::io::copy(&mut played, out).map_err(|e| e.to_string())
    }

    /// The contents a video calls `name`, with the key of each: the wallet's
    /// own, else the public ones. Two may share a name; only the one that
    /// opens the video passes its check.
    fn called(&self, name: &FilmName) -> Result<Vec<(ObjectKey, Option<ContentKey>)>, String> {
        let view = self.load_catalog()?.0.view();
        let own: Vec<_> = view
            .leaning
            .iter()
            .filter(|(_, (n, _))| n == name)
            .map(|(k, _)| (*k, view.entries.get(k).and_then(|e| self.key_of(e))))
            .collect();
        if !own.is_empty() {
            return Ok(own);
        }
        let answer = self.call("bud_storageFindRoot", json!({ "name": hex::encode(name) }))?;
        let found: Vec<_> = answer
            .get("objects")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|o| Some((parse_key(o.as_str()?).ok()?, None)))
            .collect();
        if found.is_empty() {
            return Err(format!(
                "the video leans on {}, which no live public object is called",
                hex::encode(name)
            ));
        }
        Ok(found)
    }

    /// Play the video in `film` and hold what comes out to the object. Its
    /// sources come from the network: a public record binds them.
    fn play_held(
        &self,
        record: &ObjectRecord,
        held: HeldFilm,
        film: &Path,
        out: &mut dyn Write,
    ) -> Result<u64, String> {
        let machine = Machine::find().map_err(|e| e.to_string())?;
        let cover = cover_of(film).map_err(|e| e.to_string())?;
        let depth = Depth::enter(&self.playing)?;
        let mut hold = Vec::new();
        let files = self.sources_at_hand(record, &cover.sources, &mut hold)?;
        let spool = Spool::new(self, "content", &record.commitment)?;
        machine
            .play(film, held.content_len, &files, &spool.0)
            .map_err(|e| e.to_string())?;
        drop(hold);
        drop(depth);
        let mut played = std::fs::File::open(&spool.0).map_err(|e| e.to_string())?;
        let len = held
            .accept(&mut played)
            .map_err(|_| "the QR video plays another content than its record".to_owned())?;
        played.rewind().map_err(|e| e.to_string())?;
        std::io::copy(&mut played, out).map_err(|e| e.to_string())?;
        Ok(len)
    }
}

/// `bud-qrv traces` as JSON: the smallest window hashes and the looks.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct LeftBehind {
    traces: Vec<String>,
    looks: Vec<String>,
}

impl LeftBehind {
    /// The traces and looks as the index takes them.
    pub(super) fn read(&self) -> (Vec<u64>, Vec<bud_codec::jpeg::copy::Look>) {
        (
            self.traces
                .iter()
                .filter_map(|t| u64::from_str_radix(t, 16).ok())
                .collect(),
            self.looks
                .iter()
                .filter_map(|l| {
                    let bytes = hex::decode(l).ok()?.try_into().ok()?;
                    bud_codec::jpeg::copy::Look::from_bytes(&bytes)
                })
                .collect(),
        )
    }
}

/// The sketch of a file's content, in one pass.
fn sketch_of(source: &FileSource) -> Result<Option<budlum_core::bud::reference::Sketch>, String> {
    let mut reader = source.reopen().map_err(|e| e.to_string())?;
    let mut builder = budlum_core::bud::reference::SketchBuilder::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(builder.finish());
        }
        builder.update(buf.get(..n).unwrap_or_default());
    }
}

/// How many videos deep a view is.
struct Depth<'a>(&'a std::cell::Cell<usize>);

impl<'a> Depth<'a> {
    fn enter(at: &'a std::cell::Cell<usize>) -> Result<Self, String> {
        if at.get() >= MAX_ROW {
            return Err("the row of videos is longer than the chain allows".into());
        }
        at.set(at.get() + 1);
        Ok(Self(at))
    }
}

impl Drop for Depth<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

/// A private file of one view, removed with it. Videos stand on videos, so
/// the name holds the object's.
struct Spool(PathBuf);

impl Spool {
    fn new(s: &Session, what: &str, object: &ObjectKey) -> Result<Self, String> {
        let path = s.state_dir.join(format!(
            ".bud-{what}-{}-{}",
            hex::encode(object.get(..8).unwrap_or_default()),
            std::process::id()
        ));
        drop(create_private(&path)?);
        Ok(Self(path))
    }

    fn write(&self) -> Result<std::fs::File, String> {
        create_private(&self.0)
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `bud storage scenes`: what a file is as a QR video, from writing it, and
/// what storing it costs. Nothing is sent.
pub(super) fn scenes(
    s: &Session,
    file: &Path,
    sealed: bool,
    lifetime: super::Lifetime,
) -> Result<(), String> {
    let source =
        FileSource::open(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let len = source.content_len();
    let space = s.plan(len, lifetime)?.space;
    let sealed_at = sealed.then_some((s.device, 0));
    let (stream, film) = s.code_best(&source, sealed_at, space)?;
    let (stored, sources) = match &film {
        Some(film) => {
            let len = std::fs::metadata(&film.path)
                .map_err(|e| e.to_string())?
                .len();
            (len, film.sources.clone())
        }
        None => (stream.object_len(), Vec::new()),
    };
    let mut held = Vec::new();
    for key in &sources {
        held.push(s.record_of(key)?.0.content_id.len);
    }
    let (field, value) = lifetime.request_field();
    let mut request = json!({
        "object_len": stream.object_len(),
        "content_bytes": len,
        "stored_bytes": stored,
        "is_video": film.is_some(),
        "held_bytes": held.iter().fold(0u64, |a, n| a.saturating_add(*n)),
        "class": s.class.name(),
    });
    if let Some(map) = request.as_object_mut() {
        map.insert(field.to_string(), json!(value));
        if !sources.is_empty() && !sealed {
            let keys: Vec<String> = sources.iter().map(hex::encode).collect();
            map.insert("film_sources".into(), json!(keys));
        }
    }
    let answer = s.call("bud_storagePlan", request)?;
    let view = answer
        .get("scenes")
        .filter(|v| !v.is_null())
        .ok_or("the node does not count scenes")?;
    let read = |f: &str| view.get(f).and_then(Value::as_u64).unwrap_or(0);
    println!(
        "content     {:>12} bytes, {} scenes",
        len,
        read("content_scenes")
    );
    println!(
        "stored      {:>12} bytes, {} QR codes{}",
        stored,
        read("stored_scenes"),
        if film.is_some() {
            ""
        } else {
            " (no shorter as a QR video)"
        }
    );
    println!("text        {:>12} characters", read("text_characters"));
    println!(
        "in B.U.D.   {:>12} bytes of {} contents it leans on",
        read("held_bytes"),
        sources.len()
    );
    println!("fee         {:>12} atoms", read("fee_atoms"));
    Ok(())
}

/// `bud storage put --qr-video`: the file's QR video in a file, read back
/// once; no chain is asked and nothing is sent.
pub(super) fn write_local(file: &Path, out: &Path) -> Result<(), String> {
    let machine = Machine::find().map_err(|e| e.to_string())?;
    match machine.write(file, &[], out).map_err(|e| e.to_string())? {
        Some(_) => {
            let len = std::fs::metadata(out).map_err(|e| e.to_string())?.len();
            println!("a QR video of {len} bytes in {}", out.display());
            Ok(())
        }
        None => Err("the content does not come back from its QR video".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::bud::limits::BudLimits;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A node that answers every call with an error and counts them.
    fn silent_node() -> (String, Arc<AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                count.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 503 no\r\nContent-Length: 0\r\n\r\n");
            }
        });
        (url, asked)
    }

    fn session(rpc: String, dir: &Path) -> Session {
        let entropy = [7u8; 32];
        let session = Session {
            rpc,
            key: super::super::WalletKey::from_entropy(&entropy).unwrap(),
            root: super::super::DataRoot::from_seed(&entropy),
            device: 1,
            state_dir: dir.to_path_buf(),
            fee: None,
            class: super::super::Durability::Kale,
            padding: super::super::Padding::Padme,
            outer: None,
            next_nonce: None,
            wait: std::time::Duration::from_secs(1),
            limits: std::cell::OnceCell::new(),
            local: std::cell::RefCell::new(None),
            nesting: super::super::Nesting::default(),
            pace: super::super::Pace::new(super::super::CALLS_PER_SEC),
            film: FilmHow::default(),
            machine: std::cell::OnceCell::new(),
            refs: std::cell::OnceCell::new(),
            playing: std::cell::Cell::new(0),
        };
        session.limits.set(BudLimits::TESTNET).unwrap();
        // A machine that writes nothing: what is asked comes before it.
        let none = Machine::at(PathBuf::from("/bin/false"));
        session.machine.set(Some(none)).unwrap();
        session
    }

    #[test]
    fn a_private_trace_never_leaves_the_device() {
        let dir = tempfile::tempdir().unwrap();
        let (url, asked) = silent_node();
        let s = session(url, dir.path());
        let file = dir.path().join("content");
        let text: Vec<u8> = (0..60_000u32)
            .flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes())
            .collect();
        std::fs::write(&file, text).unwrap();
        let source = FileSource::open(&file).unwrap();
        let space = SpacePlan::from(4_900);
        drop(s.code_best(&source, Some((1, 0)), space).unwrap());
        assert_eq!(
            asked.load(Ordering::SeqCst),
            0,
            "a sealed content asks nobody"
        );
        // The same content in public is looked for: the count does count.
        drop(s.code_best(&source, None, space).unwrap());
        assert!(asked.load(Ordering::SeqCst) > 0);
    }
}
