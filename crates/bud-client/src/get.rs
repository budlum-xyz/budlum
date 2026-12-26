//! Reading: whole objects in order, and any range of public ones.
//!
//! The steps that check and decode are synchronous and the network is not.
//! An object read in order takes each fetched segment as it comes
//! ([`ObjectView`]). A range is read by asking for it, fetching the piece
//! the attempt lacked and asking again ([`Fed`]): what was checked is kept,
//! so an attempt costs a lookup.

use crate::film::MAX_ROW;
use crate::host::PARALLEL;
use crate::host::{call, call_all, object_answer, Call, Host, Progress, Stage};
use crate::Error;
use bud_codec::codecs::{DERIVATION, SHARED_DICTIONARY, VERSION_DELTA};
use bud_codec::{MapEntry, REFERENCE_MAP};
use bud_core::client::{
    absorb_answer, record_from_answer, share_requests, shares_from_answer, symbols_needed,
};
use bud_core::composite::part_key;
use bud_core::content_id::{ContentIdKind, ContentKey, PublicHasher};
use bud_core::ids::ObjectKey;
use bud_core::pipeline::{ObjectRecord, PipelineError};
use bud_core::public_read::{PublicContent, PublicObjects, PLAYED};
use bud_core::segment::Segmentation;
use bud_core::stream::{fetch_verified_segment, ObjectView, Seen, SegmentFetch};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, Write};
use std::pin::Pin;
use std::rc::Rc;

/// Maps over maps a sealed view follows: a composite has two levels, and a
/// part may be a map over what it repeats.
const MAX_DEPTH: u8 = 4;
/// The longest sealed map held in memory: 1 024 bases and their copies are
/// far below it.
const MAX_MAP_BYTES: usize = 64 << 20;
/// Content bytes read at a time.
const PIECE: u64 = 1 << 20;
/// Pieces one range read may lack before it is given up: the reader holds
/// fewer than this many at once.
const MAX_MISSES: u32 = 64;

/// A live object: its record and, for a map, a derivative or a QR video, its
/// bases.
pub(crate) async fn live<H: Host>(
    host: &H,
    object: &ObjectKey,
) -> Result<(ObjectRecord, Vec<ObjectKey>), Error> {
    let answer = object_answer(host, object).await?;
    let record = record_from_answer(&answer)?;
    if record.commitment != *object {
        return Err(Error::Content("the record names another object".to_owned()));
    }
    let bases = answer
        .get("bases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|b| {
            b.as_str()
                .and_then(|h| hex::decode(h.strip_prefix("0x").unwrap_or(h)).ok())
                .and_then(|b| ObjectKey::try_from(b).ok())
                .ok_or_else(|| Error::Content("a base is not a commitment".to_owned()))
        })
        .collect::<Result<Vec<ObjectKey>, Error>>()?;
    Ok((record, bases))
}

/// Symbols of one segment, Full holders first: enough to decode it, or all
/// there are with `every`. Requests run together, a holder that answers
/// nothing is left.
async fn fetch<H: Host>(
    host: &H,
    record: &ObjectRecord,
    seg: &Segmentation,
    segment: u64,
    every: bool,
) -> Result<SegmentFetch, Error> {
    let object = record.commitment;
    let need = if every {
        u64::MAX
    } else {
        symbols_needed(seg, segment)
    };
    let placement = call(
        host,
        "bud_storageGetPlacement",
        json!({ "object": hex::encode(object), "segment": segment }),
    )
    .await?;
    let shares = shares_from_answer(segment, &placement);
    let mut queue = shares
        .iter()
        .enumerate()
        .flat_map(|(i, share)| share_requests(&object, share).map(move |request| (i, request)))
        .peekable();
    let mut silent = vec![false; shares.len()];
    let mut fetched = SegmentFetch::default();
    let mut got = 0u64;
    while got < need && queue.peek().is_some() {
        let mut from = Vec::with_capacity(PARALLEL);
        let mut calls = Vec::with_capacity(PARALLEL);
        let mut asked = 0u64;
        while calls.len() < PARALLEL && asked < need - got {
            let Some((holder, params)) = queue.next() else {
                break;
            };
            if silent.get(holder) == Some(&true) {
                continue;
            }
            asked += params.get("count").and_then(Value::as_u64).unwrap_or(0);
            from.push(holder);
            calls.push(Call {
                method: "bud_storageGetSymbols",
                params,
            });
        }
        for (holder, answer) in from.into_iter().zip(call_all(host, calls).await) {
            let took = answer.map_or(0, |a| absorb_answer(&mut fetched, &a));
            got += took;
            if took == 0 {
                if let Some(s) = silent.get_mut(holder) {
                    *s = true;
                }
            }
        }
    }
    Ok(fetched)
}

/// The bytes `skip..skip + left` of what is written, passed on.
struct Window<'o> {
    skip: u64,
    left: u64,
    out: &'o mut dyn Write,
}

impl Write for Window<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let before = usize::try_from(self.skip.min(buf.len() as u64)).unwrap_or(buf.len());
        self.skip -= before as u64;
        let rest = buf.get(before..).unwrap_or_default();
        let take = usize::try_from(self.left.min(rest.len() as u64)).unwrap_or(rest.len());
        self.out.write_all(rest.get(..take).unwrap_or_default())?;
        self.left -= take as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// What is held in memory, refused past so many bytes.
struct Held(Vec<u8>, usize);

impl Write for Held {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.len() + buf.len() > self.1 {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Write the content of `object` to `out`, opened with `key` when it is
/// sealed. The content length.
///
/// Every segment is held to the object before its bytes are written, and
/// the whole to its content id at the end: a caller that shows bytes as
/// they come shows committed ones, and keeps the file only on success.
///
/// # Errors
///
/// [`Error`]: the object is not live, too few holders answer, bytes that
/// are not the object's, or a key that does not open it.
pub async fn get<H: Host>(
    host: &H,
    object: &ObjectKey,
    key: Option<&ContentKey>,
    out: &mut dyn Write,
) -> Result<u64, Error> {
    view(host, *object, key.cloned(), out, (MAX_DEPTH, MAX_ROW)).await
}

/// The public content of `object` in memory, at most `room` bytes of it:
/// what a QR video leans on. `row` more videos may stand under it.
pub(crate) fn gather<'a, H: Host>(
    host: &'a H,
    object: ObjectKey,
    room: u64,
    row: u8,
) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, Error>> + 'a>> {
    Box::pin(async move {
        let mut out = Held(Vec::new(), usize::try_from(room).unwrap_or(usize::MAX));
        view(host, object, None, &mut out, (MAX_DEPTH, row)).await?;
        Ok(out.0)
    })
}

type Viewed<'a> = Pin<Box<dyn Future<Output = Result<u64, Error>> + 'a>>;

fn view<'a, H: Host>(
    host: &'a H,
    object: ObjectKey,
    key: Option<ContentKey>,
    out: &'a mut dyn Write,
    (depth, row): (u8, u8),
) -> Viewed<'a> {
    Box::pin(async move {
        let depth = depth
            .checked_sub(1)
            .ok_or_else(|| Error::Content("maps over maps over maps".to_owned()))?;
        let (record, bases) = live(host, &object).await?;
        match record.content_id.kind {
            ContentIdKind::Public
                if matches!(
                    record.codec,
                    REFERENCE_MAP | DERIVATION | VERSION_DELTA | SHARED_DICTIONARY
                ) =>
            {
                let end = record.content_id.len;
                read_range(host, &object, 0, end, out).await?;
                Ok(end)
            }
            ContentIdKind::Public => straight(host, (&record, &bases), None, out, row).await,
            ContentIdKind::Sealed => {
                let key = key.ok_or_else(|| Error::Content("the object is sealed".to_owned()))?;
                if bases.is_empty() {
                    return straight(host, (&record, &[]), Some(&key), out, row).await;
                }
                let mut map = Held(Vec::new(), MAX_MAP_BYTES);
                straight(host, (&record, &[]), Some(&key), &mut map, row).await?;
                sealed_map(host, &map.0, &bases, &key, out, (depth, row)).await
            }
        }
    })
}

/// An object whose content stands in it, segment by segment. The bytes of a
/// QR video stay in memory and the device plays them.
async fn straight<H: Host>(
    host: &H,
    (record, bases): (&ObjectRecord, &[ObjectKey]),
    key: Option<&ContentKey>,
    out: &mut dyn Write,
    row: u8,
) -> Result<u64, Error> {
    let seg = Segmentation::new(record.object_len, &record.profile)
        .ok_or_else(|| Error::Content("the record names no segmentation".to_owned()))?;
    let mut open = ObjectView::new(record, key)?;
    // The first segment says whether the object is a video. One is never
    // much longer than its content.
    let most = host.film_limit().saturating_add(seg.segment_bytes());
    let mut held = Held(Vec::new(), usize::try_from(most).unwrap_or(usize::MAX));
    let mut waits = true;
    while let Some(segment) = open.wants() {
        let some = fetch(host, record, &seg, segment, false).await?;
        let to: &mut dyn Write = if waits { &mut held } else { &mut *out };
        match open.push(some, to) {
            Err(PipelineError::SegmentMissing(_)) => {
                // A forged symbol was dropped, or a holder kept back.
                let all = fetch(host, record, &seg, segment, true).await?;
                open.push(all, to)?;
            }
            other => other?,
        }
        if waits && open.is_film() == Some(false) {
            waits = false;
            write_out(out, &std::mem::take(&mut held.0))?;
        }
        host.progress(Progress {
            stage: Stage::Reading,
            done: segment + 1,
            total: seg.count(),
        });
    }
    let to: &mut dyn Write = if waits { &mut held } else { &mut *out };
    match open.finish_or_film(to)? {
        Seen::Content(len) => {
            write_out(out, &held.0)?;
            Ok(len)
        }
        Seen::Film(film) => {
            let content = crate::film::play(host, (record, bases), held.0, *film, row).await?;
            write_out(out, &content)?;
            Ok(content.len() as u64)
        }
    }
}

fn write_out(out: &mut dyn Write, bytes: &[u8]) -> Result<(), Error> {
    out.write_all(bytes)
        .map_err(|e| Error::Content(e.to_string()))
}

/// The content a sealed map names: its literals, and ranges of its bases.
/// A base is keyed from the map's key and its place among the bases in
/// content order.
async fn sealed_map<H: Host>(
    host: &H,
    map: &[u8],
    bases: &[ObjectKey],
    key: &ContentKey,
    out: &mut dyn Write,
    levels: (u8, u8),
) -> Result<u64, Error> {
    let bad = |why: &str| Error::Content(format!("the map {why}"));
    let mut entries = Vec::new();
    let digests = bud_codec::walk_map(map, |e| entries.push(*e))
        .map_err(|e| Error::Content(format!("{e:?}")))?;
    if digests.len() != bases.len() {
        return Err(bad("names other bases than the chain"));
    }
    let mut ordinals: BTreeMap<u64, u64> = BTreeMap::new();
    let mut written = 0u64;
    for entry in entries {
        match entry {
            MapEntry::Copy {
                base_index,
                offset,
                len,
                ..
            } => {
                let next = ordinals.len() as u64;
                let ordinal = *ordinals.entry(base_index).or_insert(next);
                let place = usize::try_from(base_index).map_err(|_| bad("names no such base"))?;
                let base = *bases.get(place).ok_or_else(|| bad("names no such base"))?;
                if Some(&live(host, &base).await?.0.content_id.digest) != digests.get(place) {
                    return Err(bad("names another content than its base's record"));
                }
                let mut window = Window {
                    skip: offset,
                    left: len,
                    out: &mut *out,
                };
                view(
                    host,
                    base,
                    Some(part_key(key, ordinal)),
                    &mut window,
                    levels,
                )
                .await?;
                if window.left != 0 {
                    return Err(bad("copies past its base"));
                }
                written = written.saturating_add(len);
            }
            MapEntry::Literal {
                len,
                codec,
                at,
                coded_len,
            } => {
                let coded = usize::try_from(at)
                    .ok()
                    .zip(usize::try_from(at.saturating_add(coded_len)).ok())
                    .and_then(|(from, to)| map.get(from..to))
                    .ok_or_else(|| bad("is cut short"))?;
                let block = bud_codec::decode(codec, coded, len)
                    .map_err(|e| Error::Content(format!("{e:?}")))?;
                out.write_all(&block)
                    .map_err(|e| Error::Content(e.to_string()))?;
                written = written.saturating_add(len);
            }
        }
    }
    Ok(written)
}

/// What a range read lacks.
enum Missing {
    Record(ObjectKey),
    Segment(Box<ObjectRecord>, u64),
}

#[derive(Default)]
struct Pantry {
    records: BTreeMap<ObjectKey, (ObjectRecord, Vec<ObjectKey>)>,
    segment: Option<(ObjectKey, u64, Vec<u8>)>,
    missing: Option<Missing>,
}

/// The objects a range reader sees: what was fetched for it so far. An
/// attempt that lacks a piece fails and leaves its name here.
#[derive(Clone, Default)]
struct Fed(Rc<RefCell<Pantry>>);

impl PublicObjects for Fed {
    fn record(&mut self, key: &ObjectKey) -> Result<(ObjectRecord, Vec<ObjectKey>), String> {
        let mut pantry = self.0.borrow_mut();
        if let Some(known) = pantry.records.get(key) {
            return Ok(known.clone());
        }
        pantry.missing = Some(Missing::Record(*key));
        Err("not fetched yet".to_owned())
    }

    fn segment(&mut self, record: &ObjectRecord, index: u64) -> Result<Vec<u8>, String> {
        let mut pantry = self.0.borrow_mut();
        // The reader keeps what it took, so a segment is handed over once.
        match pantry.segment.take() {
            Some((object, at, bytes)) if object == record.commitment && at == index => Ok(bytes),
            _ => {
                pantry.missing = Some(Missing::Segment(Box::new(record.clone()), index));
                Err("not fetched yet".to_owned())
            }
        }
    }
}

impl Fed {
    async fn supply<H: Host>(&self, host: &H, missing: Missing) -> Result<(), Error> {
        match missing {
            Missing::Record(key) => {
                let known = live(host, &key).await?;
                self.0.borrow_mut().records.insert(key, known);
            }
            Missing::Segment(record, index) => {
                let seg = Segmentation::new(record.object_len, &record.profile)
                    .ok_or_else(|| Error::Content("the record names no segmentation".to_owned()))?;
                let check = |fetched: SegmentFetch| {
                    let mut once = Some(fetched);
                    fetch_verified_segment(&record, &seg, index, &mut |_| {
                        Ok(once.take().unwrap_or_default())
                    })
                };
                let bytes = match check(fetch(host, &record, &seg, index, false).await?) {
                    Err(PipelineError::SegmentMissing(_)) => {
                        check(fetch(host, &record, &seg, index, true).await?)?
                    }
                    other => other?,
                };
                self.0.borrow_mut().segment = Some((record.commitment, index, bytes));
            }
        }
        Ok(())
    }
}

/// Write bytes `start..end` of the public `object`'s content to `out`,
/// reading only the segments that hold them: what a player seeks with. A
/// range of the whole content is held to its content id as well.
///
/// # Errors
///
/// As [`get`], and a range past the content.
pub async fn read_range<H: Host>(
    host: &H,
    object: &ObjectKey,
    start: u64,
    end: u64,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let (record, _) = live(host, object).await?;
    if end < start || end > record.content_id.len {
        return Err(Error::Content("a range past the content".to_owned()));
    }
    let fed = Fed::default();
    let mut content = PublicContent::new(fed.clone());
    let mut at = start;
    let mut id = None;
    let mut check = None;
    let mut buf = Vec::new();
    while at < end || id.is_none() {
        let n = usize::try_from(end.saturating_sub(at).min(PIECE)).unwrap_or(0);
        buf.resize(n, 0);
        let mut misses = 0u32;
        loop {
            let tried = content.content_id(object).and_then(|known| {
                if id.is_none() {
                    content.answers(object, (start, end))?;
                }
                content.read(object, at, &mut buf).map(|()| known)
            });
            match tried {
                Ok(known) => {
                    if id.is_none() {
                        id = Some(known);
                        check = (start == 0 && end == known.len).then(PublicHasher::new);
                    }
                    break;
                }
                Err(why) => {
                    let missing = fed.0.borrow_mut().missing.take();
                    if missing.is_none() && id.is_none() && why == PLAYED {
                        // What the machine wrote plays from its start: the
                        // whole, and the range of it.
                        let mut window = Window {
                            skip: start,
                            left: end - start,
                            out,
                        };
                        let levels = (MAX_DEPTH, MAX_ROW);
                        view(host, *object, None, &mut window, levels).await?;
                        return Ok(());
                    }
                    let missing = missing.ok_or(Error::Content(why))?;
                    misses += 1;
                    if misses > MAX_MISSES {
                        return Err(Error::Content("the range does not settle".to_owned()));
                    }
                    fed.supply(host, missing).await?;
                }
            }
        }
        at += n as u64;
        if let Some(hasher) = check.as_mut() {
            hasher.update(&buf);
        }
        if at >= end {
            if let Some(hasher) = check.take() {
                if Some(hasher.finish()) != id {
                    return Err(Error::Content(
                        "the content is not the one the record names".to_owned(),
                    ));
                }
            }
        }
        out.write_all(&buf)
            .map_err(|e| Error::Content(e.to_string()))?;
    }
    Ok(())
}
