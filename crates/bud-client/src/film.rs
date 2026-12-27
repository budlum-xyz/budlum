//! QR videos between the network and the device's machine: which contents a
//! new one leans on, and what a stored one is played with.

use crate::get::{gather, live};
use crate::host::{call, Host, Progress, Stage};
use crate::{Error, Lean};
use bud_core::content_id::ContentIdKind;
use bud_core::film::{film_name, Cover, FilmName, MAX_SOURCES};
use bud_core::ids::ObjectKey;
use bud_core::params::RefParams;
use bud_core::pipeline::ObjectRecord;
use bud_core::stream::{HeldFilm, Reopen, Scratch, ScratchFile};
use serde_json::{json, Value};
use std::io;

/// The longest row of videos a reader follows.
pub(crate) const MAX_ROW: u8 = 64;

/// A video the machine wrote, and the public objects it leans on.
pub(crate) struct Film {
    pub bytes: Vec<u8>,
    /// Ascending, as the record binds them.
    pub sources: Vec<ObjectKey>,
}

/// A content a new one may lean on.
struct Near {
    key: ObjectKey,
    name: FilmName,
    bytes: Vec<u8>,
}

fn keys(answer: &Value, list: &str, field: Option<&str>) -> Vec<ObjectKey> {
    answer
        .get(list)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| {
            let hexed = field.map_or(Some(v), |f| v.get(f))?.as_str()?;
            hex::decode(hexed).ok()?.try_into().ok()
        })
        .collect()
}

/// The public contents near `source`, each fetched whole. What the network
/// answers is a hint: a content that does not come, or that a cold reader
/// could not afford, is left out.
async fn near<H: Host>(
    host: &H,
    source: &dyn Reopen,
    lean: &Lean,
    refs: &RefParams,
) -> Result<Vec<Near>, Error> {
    let (asked, must) = match lean {
        Lean::On(keys) => (keys.clone(), true),
        Lean::Search => {
            let Some(left) = host.traces(source).await else {
                return Ok(Vec::new());
            };
            let request = json!({ "traces": left.traces, "looks": left.looks });
            // A node without the index refuses: nothing is near then.
            let found = call(host, "bud_storageFindBase", request).await;
            let found =
                found.map_or_else(|_| Vec::new(), |a| keys(&a, "candidates", Some("object")));
            (found, false)
        }
    };
    let mut cold_left = refs.read_budget(source.content_len());
    let mut room = host.film_limit();
    let mut out: Vec<Near> = Vec::new();
    for key in asked.into_iter().take(MAX_SOURCES) {
        let got = one(host, &key, refs, &mut cold_left, &mut room).await;
        match got {
            Ok(Some(n)) if out.iter().all(|o| o.name != n.name) => out.push(n),
            Err(e) if must => return Err(e),
            Ok(None) if must => {
                return Err(Error::Content(format!(
                    "{} is not a content a QR video may lean on",
                    hex::encode(key)
                )))
            }
            _ => {}
        }
    }
    Ok(out)
}

async fn one<H: Host>(
    host: &H,
    key: &ObjectKey,
    refs: &RefParams,
    cold_left: &mut u64,
    room: &mut u64,
) -> Result<Option<Near>, Error> {
    let answer = crate::host::object_answer(host, key).await?;
    let number = |f: &str| answer.pointer(f).and_then(Value::as_u64);
    let stands = answer
        .pointer("/film/may_be_source")
        .and_then(Value::as_bool)
        == Some(true);
    let (Some(row), Some(cold)) = (number("/film/row"), number("/film/cold_bytes")) else {
        return Ok(None);
    };
    if !stands || row >= u64::from(refs.chain_max_differences) || cold > *cold_left {
        return Ok(None);
    }
    let bytes = gather(host, *key, *room, MAX_ROW).await?;
    *cold_left -= cold;
    *room -= bytes.len() as u64;
    Ok(Some(Near {
        key: *key,
        name: film_name(&bytes),
        bytes,
    }))
}

/// `source` as a QR video, when the chain takes them, the device writes them
/// and the content comes back from it. A sealed content leans on nothing and
/// nobody is asked about it.
pub(crate) async fn write<H: Host>(
    host: &H,
    source: &dyn Reopen,
    sealed: bool,
    lean: &Lean,
    refs: &RefParams,
) -> Result<Option<Film>, Error> {
    let len = source.content_len();
    if len == 0 || len > host.film_limit() {
        return Ok(None);
    }
    let shown = |done| {
        host.progress(Progress {
            stage: Stage::Filming,
            done,
            total: 1,
        });
    };
    shown(0);
    let near = if sealed {
        Vec::new()
    } else {
        near(host, source, lean, refs).await?
    };
    let (mut names, mut contents) = (Vec::new(), Vec::new());
    for n in near {
        names.push((n.name, n.key));
        contents.push(n.bytes);
    }
    let Some(bytes) = host.write_film(source, contents).await else {
        return Ok(None);
    };
    let cover = Cover::read(&bytes).map_err(|e| Error::Content(e.to_string()))?;
    let mut sources = cover
        .sources
        .iter()
        .map(|name| {
            let key = names.iter().find(|n| n.0 == *name).map(|n| n.1);
            key.ok_or_else(|| Error::Content("the video leans on a stranger".to_owned()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    sources.sort_unstable();
    shown(1);
    Ok(Some(Film { bytes, sources }))
}

/// `bytes` as a store of `scratch`.
pub(crate) fn stored<S: Scratch + ?Sized>(
    scratch: &S,
    bytes: &[u8],
) -> io::Result<Box<dyn ScratchFile>> {
    let mut file = scratch.create()?;
    file.write(bytes)?;
    file.close()?;
    Ok(file)
}

/// The content of the video `film` of `record`, played with what it leans on
/// and held to the content id.
pub(crate) async fn play<H: Host>(
    host: &H,
    (record, bases): (&ObjectRecord, &[ObjectKey]),
    film: Vec<u8>,
    held: HeldFilm,
    row: u8,
) -> Result<Vec<u8>, Error> {
    let limit = host.film_limit();
    if held.content_len > limit {
        return Err(Error::Content(format!(
            "the QR video holds {} bytes and this device plays {limit}: \
             read it with `bud storage get`",
            held.content_len
        )));
    }
    let row = row
        .checked_sub(1)
        .ok_or_else(|| Error::Content("the row of QR videos has no end".to_owned()))?;
    let cover = Cover::read(&film).map_err(|e| Error::Content(e.to_string()))?;
    let mut sources = Vec::new();
    let mut room = limit;
    if record.content_id.kind == ContentIdKind::Public {
        if bases.len() != cover.sources.len() {
            return Err(Error::Content(
                "the cover names other sources than the record".to_owned(),
            ));
        }
        for base in bases {
            let bytes = gather(host, *base, room, row).await?;
            room -= bytes.len() as u64;
            sources.push(bytes);
        }
    } else {
        // A sealed video tells its sources only inside its seal.
        for name in &cover.sources {
            let bytes = by_name(host, name, room, row).await?;
            room -= bytes.len() as u64;
            sources.push(bytes);
        }
    }
    let content = host.play_film(film, sources).await.map_err(Error::Host)?;
    held.accept(&mut content.as_slice())?;
    Ok(content)
}

/// The public content called `name`. More than one may be: the root of what
/// comes says which.
async fn by_name<H: Host>(host: &H, name: &FilmName, room: u64, row: u8) -> Result<Vec<u8>, Error> {
    let request = json!({ "name": hex::encode(name) });
    let answer = call(host, "bud_storageFindRoot", request).await?;
    for key in keys(&answer, "objects", None) {
        let public = live(host, &key).await;
        if !public.is_ok_and(|(r, _)| r.content_id.kind == ContentIdKind::Public) {
            continue;
        }
        if let Ok(bytes) = gather(host, key, room, row).await {
            if film_name(&bytes) == *name {
                return Ok(bytes);
            }
        }
    }
    Err(Error::Content(format!(
        "the video leans on {}, which no live public object is called",
        hex::encode(name)
    )))
}
