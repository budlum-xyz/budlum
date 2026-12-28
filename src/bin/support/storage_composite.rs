//! `bud storage put` for content longer than one object, and the reading
//! of any reference map.
//!
//! A long file is cut into parts of `max_object_bytes - 1 MiB` (less when
//! sealed), each registered as an ordinary object, then mapped by one map,
//! or by intermediate maps of 1 024 parts under a top map. The catalog lists
//! the top map alone. A journal beside the file, readable by its owner
//! alone, names each registered part, so a second run registers none twice;
//! it is removed once every share is delivered.

use super::film::{AtHand, Film};
use super::{
    check_lifetime, client, parse_key, parse_plan, parse_rpc_u64, rpc_call, write_private, BudTx,
    CatalogEntry, CatalogOp, ContentKey, EntryVisibility, FileSource, FountainError, Lifetime,
    ObjectKey, ObjectRecord, PipelineError, Plan, PutHow, Reopen, Session, StreamUpload, Value,
};
use budlum_core::bud::bof1::Header;
use budlum_core::bud::composite::{
    self, key_at, leaf_key, map_over, part_ranges, BaseViewer, CompositeQuote, CompositeShape,
    MapChild, ObjectAt, ResumeJournal, SpooledBases, MAP_FANOUT,
};
use budlum_core::bud::content_id::{ContentId, ContentIdKind, PublicHasher};
use budlum_core::bud::limits::Profile;
use budlum_core::bud::outer::Layout;
use budlum_core::bud::pipeline::{
    fresh_sealed_salt, prepare_public_map, prepare_sealed_map, PreparedUpload, SpacePlan,
};
use budlum_core::bud::seal::Padding;
use budlum_core::bud::segment::Segmentation;
use budlum_core::bud::stream::{
    fetch_verified_segment, object_stream, view_object_reader, FileRange,
};
use serde_json::json;
use std::io::{Read, Seek, Write};
use std::path::Path;

/// Epochs an intermediate map outlives the top map by: the top map is
/// registered after it and must not outlive a map it stands on.
const INTERMEDIATE_SLACK_EPOCHS: u64 = 64;

/// Refuse an upload the wallet cannot pay for as a whole, before any part
/// is registered.
pub(super) fn covers(total: u64, spendable: u64) -> Result<(), String> {
    if total > spendable {
        return Err(format!(
            "the whole upload costs {total} atoms and the wallet can spend {spendable}: \
             nothing was registered"
        ));
    }
    Ok(())
}

impl Session {
    /// What the wallet can spend now.
    pub(super) fn spendable(&self) -> Result<u64, String> {
        let value = rpc_call(
            &self.rpc,
            "bud_getBalance",
            json!([self.key.address().to_hex()]),
        )?;
        parse_rpc_u64(&value, "bud_getBalance")
    }

    /// A plan for `content_len` bytes stored as parts and maps.
    pub(super) fn plan_composite(
        &self,
        content_len: u64,
        sealed: bool,
        lifetime: Lifetime,
    ) -> Result<(Plan, Option<CompositeQuote>), String> {
        let mut request = json!({
            "object_len": 1,
            "content_len": content_len,
            "sealed": sealed,
            "part_len": self.part_len(sealed)?,
        });
        let (field, value) = lifetime.request_field();
        if let Some(map) = request.as_object_mut() {
            map.insert(field.to_string(), json!(value));
            map.insert("class".to_owned(), json!(self.class.name()));
        }
        let answer = self.call("bud_storagePlan", request)?;
        let (plan, limits) = parse_plan(&answer)?;
        lifetime.check_planned(plan.lifetime_epochs)?;
        let _ = self.limits.set(limits);
        let quote = answer
            .get("composite")
            .filter(|c| !c.is_null())
            .map(|c| serde_json::from_value(c.clone()).map_err(|e| e.to_string()))
            .transpose()?;
        Ok((plan, quote))
    }

    /// The owner and live state of an object the chain holds.
    fn object_answer(&self, key: &ObjectKey) -> Result<Value, String> {
        self.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(key) }),
        )
    }

    /// Register one coded object and wait for its block.
    fn register_and_wait(&mut self, tx: BudTx) -> Result<(), String> {
        let hash = self.send_bud(tx)?;
        self.wait_included(&[hash])
    }

    /// The bases a map's record binds, as the chain lists them.
    pub(super) fn map_bases(&self, map: &ObjectKey) -> Result<Vec<ObjectKey>, String> {
        let answer = self.object_answer(map)?;
        answer
            .get("bases")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{} lists no bases", hex::encode(map)))?
            .iter()
            .map(|b| {
                b.as_str()
                    .ok_or_else(|| "a base is not hex".to_owned())
                    .and_then(parse_key)
            })
            .collect()
    }

    /// View a reference map `object` into `out`, sealed under `key` or
    /// public, reading its bases through one spool file at a time. Its
    /// content length.
    pub(super) fn view_map(
        &self,
        object: &ObjectKey,
        record: &ObjectRecord,
        key: Option<&ContentKey>,
        local: Option<&mut std::fs::File>,
        out: &mut dyn Write,
    ) -> Result<u64, String> {
        let bases = self.map_bases(object)?;
        let spool = map_spool(&self.state_dir, object);
        let guard = super::TempFile::new(&spool);
        let mut file = super::qr::open_spool(&spool)?;
        let seg = Segmentation::new(record.object_len, &record.profile)
            .ok_or("the record names no segmentation")?;
        let fetch = |segment| {
            self.fetch_segment(object, &seg, segment)
                .map_err(|e| PipelineError::Fountain(FountainError::Io(e)))
        };
        let public = record.content_id.kind == ContentIdKind::Public;
        {
            let mut writer = std::io::BufWriter::new(&mut file);
            if let Some(src) = local {
                // Bytes rebuilt from frames, already held to the commitment.
                if public {
                    std::io::copy(src, &mut writer).map_err(|e| e.to_string())?;
                } else {
                    let key = key.ok_or("a sealed map needs its key")?;
                    view_object_reader(record, Some(key), src, &mut writer)
                        .map_err(|e| format!("{e:?}"))?;
                }
            } else if public {
                object_stream(record, &mut writer, fetch).map_err(|e| format!("{e:?}"))?;
            } else {
                let key = key.ok_or("a sealed map needs its key")?;
                client::open_view_stream(record, Some(key), &mut writer, fetch)
                    .map_err(|e| e.to_string())?;
            }
            writer.flush().map_err(|e| e.to_string())?;
        }
        file.rewind().map_err(|e| e.to_string())?;
        let len = if public {
            let digests = map_digests_of_object(&mut file)?;
            file.rewind().map_err(|e| e.to_string())?;
            let mut viewer = NetViewer { s: self };
            let mut readers = SpooledBases::new(&mut viewer, bases, digests, None, &self.state_dir)
                .map_err(|e| e.to_string())?;
            composite::rebuild_public_map(&mut file, &record.content_id.digest, &mut readers, out)
                .map_err(|e| e.to_string())?
        } else {
            let digests = composite::map_digests(&mut file).map_err(|e| e.to_string())?;
            file.rewind().map_err(|e| e.to_string())?;
            let mut viewer = NetViewer { s: self };
            let mut readers =
                SpooledBases::new(&mut viewer, bases, digests, key.cloned(), &self.state_dir)
                    .map_err(|e| e.to_string())?;
            composite::rebuild_sealed_map(&mut file, &mut readers, out)
                .map_err(|e| e.to_string())?
        };
        drop(guard);
        Ok(len)
    }
}

/// The digests a public map object names: its payload's base list.
pub(super) fn map_digests_of_object(file: &mut std::fs::File) -> Result<Vec<[u8; 32]>, String> {
    let mut head = [0u8; 512];
    let got = file.read(&mut head).map_err(|e| e.to_string())?;
    let (_, used) =
        Header::decode_prefix(head.get(..got).unwrap_or_default()).map_err(|e| format!("{e:?}"))?;
    file.seek(std::io::SeekFrom::Start(used as u64))
        .map_err(|e| e.to_string())?;
    composite::map_digests(file).map_err(|e| e.to_string())
}

/// The network as a map's base viewer.
struct NetViewer<'s> {
    s: &'s Session,
}

impl BaseViewer for NetViewer<'_> {
    fn digest(&mut self, key: &ObjectKey) -> Result<[u8; 32], String> {
        Ok(self.s.record_of(key)?.0.content_id.digest)
    }

    fn view(
        &mut self,
        key: &ObjectKey,
        content_key: Option<&ContentKey>,
        out: &mut dyn Write,
    ) -> Result<u64, String> {
        self.s.view_to(key, content_key, out)
    }

    fn read_range(
        &mut self,
        key: &ObjectKey,
        offset: u64,
        hint: u64,
        buf: &mut [u8],
    ) -> Result<bool, String> {
        let (record, seg) = self.s.record_of(key)?;
        if record.content_id.kind != ContentIdKind::Public
            || !matches!(record.codec, 0 | bud_codec::BLOCK_FRAME)
        {
            return Ok(false);
        }
        let mut at = SegmentsAt {
            s: self.s,
            key: *key,
            record,
            seg,
            cached: None,
        };
        composite::read_public_range(&mut at, offset, hint, buf)
    }
}

/// An object's verified bytes by position, one segment fetched and kept at
/// a time: a raw base's range comes from the segments that hold it alone.
struct SegmentsAt<'s> {
    s: &'s Session,
    key: ObjectKey,
    record: ObjectRecord,
    seg: Segmentation,
    cached: Option<(u64, Vec<u8>)>,
}

impl ObjectAt for SegmentsAt<'_> {
    fn object_len(&self) -> u64 {
        self.record.object_len
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> Result<(), String> {
        let mut done = 0usize;
        while done < buf.len() {
            let at = pos + done as u64;
            let index = (0..self.seg.count())
                .find(|i| {
                    let start = self.seg.offset(*i).unwrap_or(u64::MAX);
                    let len = self.seg.len(*i).unwrap_or(0);
                    at >= start && at < start.saturating_add(len)
                })
                .ok_or("a position past the object")?;
            if self.cached.as_ref().is_none_or(|(i, _)| *i != index) {
                let mut fetch = |segment| {
                    self.s
                        .fetch_segment(&self.key, &self.seg, segment)
                        .map_err(|e| PipelineError::Fountain(FountainError::Io(e)))
                };
                let bytes = fetch_verified_segment(&self.record, &self.seg, index, &mut fetch)
                    .map_err(|e| format!("{e:?}"))?;
                self.cached = Some((index, bytes));
            }
            let (_, bytes) = self.cached.as_ref().ok_or("segment")?;
            let start = self.seg.offset(index).ok_or("segment")?;
            let from = usize::try_from(at - start).map_err(|e| e.to_string())?;
            let take = (bytes.len() - from).min(buf.len() - done);
            buf.get_mut(done..done + take)
                .ok_or("range")?
                .copy_from_slice(bytes.get(from..from + take).ok_or("range")?);
            done += take;
        }
        Ok(())
    }
}

/// One registered child of a level, in content order.
struct Registered {
    child: MapChild,
    /// Coded again from the source at delivery.
    source: Source,
}

/// How a registered child's shares are delivered.
enum Source {
    /// A part: coded again from its file range.
    Part {
        /// What the range codes to; the child's key is where it stands.
        commitment: ObjectKey,
        offset: u64,
        len: u64,
        salt: Option<[u8; 32]>,
        key: Option<ContentKey>,
    },
    /// A map: kept coded, it is small.
    Map(Box<PreparedUpload>),
    /// Another owner's object the part deduplicated onto: delivered by it.
    Foreign,
}

/// The content id of each map below the top of a public composite, level
/// by level, read in one pass over the file: a public map names the
/// content it rebuilds.
fn group_ids(
    file: &Path,
    shape: &CompositeShape,
    span: u64,
) -> Result<(ContentId, Vec<Vec<ContentId>>), String> {
    let mut levels: Vec<Vec<ContentId>> = vec![Vec::new(); usize::from(shape.levels)];
    let mut whole = PublicHasher::new();
    let mut reader = std::io::BufReader::with_capacity(
        1 << 20,
        std::fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?,
    );
    // Level l (1-based) groups `span * 1024^l` bytes.
    let widths: Vec<u64> = (1..shape.levels)
        .map(|l| span.saturating_mul(MAP_FANOUT.saturating_pow(u32::from(l))))
        .collect();
    let mut hashers: Vec<(PublicHasher, u64)> =
        widths.iter().map(|_| (PublicHasher::new(), 0)).collect();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let mut chunk = buf.get(..n).unwrap_or_default();
        whole.update(chunk);
        while !chunk.is_empty() {
            // Feed every level up to the nearest group end.
            if hashers.is_empty() {
                break;
            }
            let step = hashers
                .iter()
                .zip(&widths)
                .map(|((_, seen), w)| w - seen)
                .min()
                .unwrap_or(chunk.len() as u64)
                .min(chunk.len() as u64);
            let step = usize::try_from(step).map_err(|e| e.to_string())?;
            let (head, rest) = chunk.split_at(step);
            for (l, ((hasher, seen), width)) in hashers.iter_mut().zip(&widths).enumerate() {
                hasher.update(head);
                *seen += step as u64;
                if *seen == *width {
                    let done = std::mem::replace(hasher, PublicHasher::new());
                    levels
                        .get_mut(l + 1)
                        .ok_or("a map level past the composite's depth")?
                        .push(done.finish());
                    *seen = 0;
                }
            }
            chunk = rest;
        }
    }
    for (l, (hasher, seen)) in hashers.into_iter().enumerate() {
        if seen > 0 {
            levels
                .get_mut(l + 1)
                .ok_or("a map level past the composite's depth")?
                .push(hasher.finish());
        }
    }
    Ok((whole.finish(), levels))
}

/// What registering a composite left to deliver, and its top map.
struct Laid {
    deliver: Vec<Registered>,
    top: ObjectKey,
    /// The whole content's id; of a public composite only.
    id: ContentId,
}

/// Where the bytes of map `object` are spooled. A map may stand on maps,
/// each viewed while the one above it is still read, so every map has a
/// spool of its own.
fn map_spool(dir: &Path, object: &ObjectKey) -> std::path::PathBuf {
    dir.join(format!(
        ".bud-map-{}-{}",
        hex::encode(object),
        std::process::id()
    ))
}

/// What laying a composite out reads at every step.
struct LayCtx<'a> {
    /// Whether the composite is fixed already: a file that no longer
    /// rebuilds it is refused, and nothing is registered in its place.
    fixed: bool,
    file: &'a Path,
    plan: &'a Plan,
    top_key: Option<&'a ContentKey>,
    shape: CompositeShape,
    limits: budlum_core::bud::limits::BudLimits,
    journal_path: std::path::PathBuf,
    me: String,
    whole_id: ContentId,
    ids: Vec<Vec<ContentId>>,
}

/// Whether the chain holds `key` live.
fn is_live(s: &Session, key: &ObjectKey) -> Result<bool, String> {
    Ok(s.object_answer(key)?.get("status").and_then(Value::as_str) == Some("live"))
}

/// The salt a journal entry names, if it names one.
fn journaled_salt(hexed: &str) -> Option<[u8; 32]> {
    hex::decode(hexed)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
}

/// Register every part and map of `file` not registered yet, as the journal
/// says, and lay out what to deliver. Run again after an interruption, it
/// registers nothing twice: a journaled object that is live is coded again
/// (with its journaled salt) for delivery and not sent. The journal knows
/// the file by its length alone, so a journaled object the file (or the key
/// of this upload) no longer rebuilds is dropped and registered anew; with
/// `fixed` it is an error.
fn lay_composite(
    s: &mut Session,
    file: &Path,
    plan: &Plan,
    top_key: Option<&ContentKey>,
    journal: &mut ResumeJournal,
    fixed: bool,
) -> Result<Laid, String> {
    let shape = CompositeShape::of(journal.content_len, journal.span).map_err(|e| e.to_string())?;
    let (whole_id, ids) = if top_key.is_some() {
        (ContentId::public(&[]), Vec::new())
    } else {
        group_ids(file, &shape, journal.span)?
    };
    let ctx = LayCtx {
        fixed,
        file,
        plan,
        top_key,
        shape,
        limits: *s.limits()?,
        journal_path: ResumeJournal::path_for(file),
        me: hex::encode(s.key.address().0),
        whole_id,
        ids,
    };
    let mut level = lay_parts(s, &ctx, journal)?;
    let mut deliver: Vec<Registered> = Vec::new();
    // Levels 1..: maps over 1 024 children each; the last level is the top.
    let fanout = usize::try_from(MAP_FANOUT).unwrap_or(1_024);
    for depth in 1..=shape.levels {
        let mut chunks: Vec<Vec<Registered>> = Vec::new();
        for r in level {
            match chunks.last_mut() {
                Some(chunk) if chunk.len() < fanout => chunk.push(r),
                _ => chunks.push(vec![r]),
            }
        }
        let mut next = Vec::new();
        for (g, chunk) in (0u64..).zip(chunks) {
            let children: Vec<MapChild> = chunk.iter().map(|r| r.child.clone()).collect();
            next.push(lay_map(s, &ctx, journal, depth, g, &children)?);
            deliver.extend(chunk);
        }
        level = next;
    }
    let top = level.pop().ok_or("no top map")?;
    let key = top.child.key;
    deliver.push(top);
    Ok(Laid {
        deliver,
        top: key,
        id: ctx.whole_id,
    })
}

/// Level 0 of a composite: every part, registered unless the journal names
/// it live.
fn lay_parts(
    s: &mut Session,
    ctx: &LayCtx<'_>,
    journal: &mut ResumeJournal,
) -> Result<Vec<Registered>, String> {
    let shape = &ctx.shape;
    let sps = ctx.plan.space;
    let mut level: Vec<Registered> = Vec::new();
    for (i, (offset, plen)) in (0u64..).zip(part_ranges(journal.content_len, journal.span)) {
        let part_key = ctx.top_key.map(|k| leaf_key(k, shape, i));
        let journaled = journal
            .part(i)
            .and_then(|p| Some((parse_key(&p.object).ok()?, journaled_salt(&p.salt))));
        let range = FileRange::open(ctx.file, offset, plen).map_err(|e| e.to_string())?;
        let kept = match journaled {
            Some((key, salt)) if is_live(s, &key)? => {
                let part = (&range, part_key.as_ref(), salt);
                if still_rebuilds(s, ctx, part, &key)? {
                    Some((key, salt))
                } else if ctx.fixed {
                    return Err("the file no longer rebuilds a part it registered".into());
                } else {
                    None
                }
            }
            _ => None,
        };
        let (key, salt) = match kept {
            Some(kept) => kept,
            None => {
                let spool = (s.state_dir.as_path(), s.padding);
                let salt = part_key.as_ref().map(|_| fresh_sealed_salt());
                // Each public part may lean on the one before it.
                let before = level
                    .last()
                    .filter(|r| part_key.is_none() && r.child.own)
                    .and_then(|r| Some((r.child.key, offset.checked_sub(r.child.len)?)));
                let film = film_part(s, ctx.file, (offset, plen), before)?;
                let stream = match &film {
                    Some(film) => film.upload(s, &range, part_key.clone().zip(salt), sps)?,
                    None => code_part(&range, part_key.as_ref(), salt, &ctx.limits, sps, spool)?,
                };
                let (record, roots) = stream
                    .record()
                    .map_err(|e| format!("coding part {i}: {e:?}"))?;
                let key = record.commitment;
                let (tx, _) = s.registration(
                    &stream,
                    (&record, &roots),
                    film.as_ref(),
                    ctx.plan.lifetime_epochs,
                )?;
                if let Some(film) = &film {
                    film.keep_for(s, &key)?;
                }
                s.register_and_wait(tx)?;
                journal.record(i, &key, salt.as_ref().map(<[u8; 32]>::as_slice));
                write_private(&ctx.journal_path, journal.encode()?.as_bytes())?;
                (key, salt)
            }
        };
        let commitment = key;
        let key = s.settled_key(&commitment)?;
        let answer = s.object_answer(&key)?;
        let owner = answer
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let own = owner == ctx.me;
        if !own && answer.get("custody_confirmed").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "part {i} deduplicates onto {}, owned by {owner}, which cannot stand as a \
                 base yet; run the upload again once it is confirmed",
                hex::encode(key)
            ));
        }
        let digest = s.record_of(&key)?.0.content_id.digest;
        level.push(Registered {
            child: MapChild {
                key,
                digest,
                len: plen,
                own,
            },
            source: if own {
                Source::Part {
                    commitment,
                    offset,
                    len: plen,
                    salt,
                    key: part_key,
                }
            } else {
                Source::Foreign
            },
        });
        println!("part {}/{}: {}", i + 1, shape.parts, hex::encode(key));
    }
    Ok(level)
}

/// Whether the part `range` still codes to the journaled object `key` under
/// its key and salt.
fn still_rebuilds(
    s: &Session,
    ctx: &LayCtx<'_>,
    (range, part_key, salt): (&FileRange, Option<&ContentKey>, Option<[u8; 32]>),
    key: &ObjectKey,
) -> Result<bool, String> {
    let space = ctx.plan.space;
    let spool = (s.state_dir.as_path(), s.padding);
    let coded = |part_key: Option<&ContentKey>, salt| {
        code_part(range, part_key, salt, &ctx.limits, space, spool)?
            .record()
            .map(|(record, _)| record)
            .map_err(|e| format!("coding a part: {e:?}"))
    };
    let record = s.record_of(key)?.0;
    if record.codec != bud_codec::QRV {
        return Ok(coded(part_key, salt)?.commitment == *key);
    }
    // A QR video waits here until its shares are out.
    if let Some(film) = Film::waiting(s, key)? {
        let (record, _) = film
            .upload(s, range, part_key.cloned().zip(salt), space)?
            .record()
            .map_err(|e| format!("coding a part: {e:?}"))?;
        return Ok(record.commitment == *key);
    }
    if part_key.is_none() {
        return Ok(coded(None, None)?.content_id == record.content_id);
    }
    // A sealed one names its content to nobody: what is out already stands,
    // and a new upload makes its own.
    Ok(ctx.fixed)
}

/// The part of `file` at `offset` as a QR video that may lean on the part
/// `before` it (its object and where it starts). `None` without a machine,
/// and for a part that does not come back.
fn film_part(
    s: &Session,
    file: &Path,
    (offset, len): (u64, u64),
    before: Option<(ObjectKey, u64)>,
) -> Result<Option<Film>, String> {
    let Some(machine) = s.machine()? else {
        return Ok(None);
    };
    let cut = |at: u64, len: u64, what: &str| -> Result<super::TempFile, String> {
        let path = part_path(s, what);
        let guard = super::TempFile::new(&path);
        let mut out = super::create_private(&path)?;
        let range = FileRange::open(file, at, len).map_err(|e| e.to_string())?;
        range
            .reopen()
            .and_then(|mut r| std::io::copy(&mut r, &mut out))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(guard)
    };
    let content = cut(offset, len, "part")?;
    let mut near = Vec::new();
    let mut hold = None;
    if let Some((key, at)) = before {
        // One that already stands on a full row begins a new one.
        if let Some(name) = s.stands_for_own(&key)? {
            hold = Some(cut(at, offset - at, "part-before")?);
            near.push(AtHand {
                key,
                path: part_path(s, "part-before"),
                name,
            });
        }
    }
    let film = s.film_of(machine, &part_path(s, "part"), &near);
    drop(hold);
    drop(content);
    film
}

fn part_path(s: &Session, what: &str) -> std::path::PathBuf {
    s.state_dir
        .join(format!(".bud-{what}-{}", std::process::id()))
}

/// Map `g` at `depth` over `children`, registered unless the journal names
/// it live; what the next level stands on.
fn lay_map(
    s: &mut Session,
    ctx: &LayCtx<'_>,
    journal: &mut ResumeJournal,
    depth: u8,
    g: u64,
    children: &[MapChild],
) -> Result<Registered, String> {
    let shape = &ctx.shape;
    let sps = ctx.plan.space;
    let top = depth == shape.levels;
    let lifetime = ctx
        .plan
        .lifetime_epochs
        .saturating_add(INTERMEDIATE_SLACK_EPOCHS * u64::from(shape.levels - depth));
    let plan_map = map_over(children).map_err(|e| e.to_string())?;
    let journaled = journal
        .map(depth, g)
        .and_then(|p| Some((parse_key(&p.object).ok()?, journaled_salt(&p.salt))));
    let mut reuse = match journaled {
        Some((key, salt)) if is_live(s, &key)? => Some((key, salt)),
        _ => None,
    };
    let mut salt = ctx.top_key.map(|_| {
        reuse
            .and_then(|(_, salt)| salt)
            .unwrap_or_else(fresh_sealed_salt)
    });
    let prepare = |salt: Option<[u8; 32]>| match (ctx.top_key, salt) {
        (Some(top_ck), Some(salt)) => prepare_sealed_map(
            &plan_map.payload,
            &key_at(top_ck, shape, depth, g),
            salt,
            &plan_map.bases,
            &ctx.limits,
            sps,
        )
        .map_err(|e| format!("coding a map: {e:?}")),
        _ => {
            let id = if top {
                ctx.whole_id
            } else {
                *ctx.ids
                    .get(usize::from(depth))
                    .and_then(|l| l.get(usize::try_from(g).unwrap_or(usize::MAX)))
                    .ok_or("a map's content id was not read")?
            };
            prepare_public_map(
                plan_map.payload.clone(),
                id,
                &plan_map.bases,
                &Profile::P0,
                sps,
            )
            .map_err(|e| format!("coding a map: {e:?}"))
        }
    };
    let mut prepared = prepare(salt)?;
    if reuse.is_some_and(|(k, _)| k != prepared.record.commitment) {
        if ctx.fixed {
            return Err("the file no longer rebuilds a map it registered".into());
        }
        // Another map than the journaled one: its salt is spent.
        reuse = None;
        salt = ctx.top_key.map(|_| fresh_sealed_salt());
        prepared = prepare(salt)?;
    }
    let key = prepared.record.commitment;
    if reuse.is_none() {
        s.register_and_wait(BudTx::RegisterMap {
            record: prepared.record.clone(),
            bases: plan_map.bases.clone(),
            parts: plan_map.parts.clone(),
            lifetime_epochs: lifetime,
            gateway: None,
            max_fee: None,
            ticket: None,
        })?;
        journal.record_map(depth, g, &key, salt.as_ref().map(<[u8; 32]>::as_slice));
        write_private(&ctx.journal_path, journal.encode()?.as_bytes())?;
    }
    let key = s.settled_key(&key)?;
    println!(
        "{} {g} over {} children: {}",
        if top { "map" } else { "intermediate map" },
        children.len(),
        hex::encode(key)
    );
    Ok(Registered {
        child: MapChild {
            key,
            digest: prepared.record.content_id.digest,
            len: plan_map.content_len,
            own: true,
        },
        source: Source::Map(Box::new(prepared)),
    })
}

/// A part's coding: sealed under its key and salt, or public.
fn code_part<'a>(
    range: &'a FileRange,
    key: Option<&ContentKey>,
    salt: Option<[u8; 32]>,
    limits: &budlum_core::bud::limits::BudLimits,
    space: SpacePlan,
    (spool_dir, padding): (&Path, Padding),
) -> Result<StreamUpload<'a>, String> {
    match (key, salt) {
        (Some(k), Some(salt)) => {
            StreamUpload::sealed(range, k, salt, &Profile::P0, limits, space, spool_dir)
                .and_then(|stream| stream.padded(padding))
        }
        _ => StreamUpload::public(range, &Profile::P0, limits, space, spool_dir),
    }
    .map_err(|e| format!("coding: {e:?}"))
}

/// A composite upload checked and ready to lay: its price is covered.
struct Ready {
    plan: Plan,
    journal: ResumeJournal,
    journal_path: std::path::PathBuf,
    len: u64,
}

/// Plan the parts and maps of `file`, load the journal of an unfinished run
/// and check that the wallet covers what is still owed. Nothing is sent.
fn ready(s: &Session, file: &Path, sealed: bool, lifetime: Lifetime) -> Result<Ready, String> {
    let source =
        FileSource::open(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let len = source.content_len();
    let (plan, quote) = s.plan_composite(len, sealed, lifetime)?;
    check_lifetime(&plan)?;
    if !plan.registrable {
        return Err(format!(
            "the network holds {} Full custodians of the {} a registration needs",
            plan.full_holders, plan.needed_holders
        ));
    }
    let max = s.limits()?.max_object_bytes;
    let span = s.part_len(sealed)?;
    let quote = quote.ok_or("the node did not price the parts: it predates composite plans")?;
    println!(
        "{len} bytes exceed one part ({span} bytes): {} parts under {} level(s) of maps, \
         {} atoms in all",
        quote.parts, quote.levels, quote.fee_atoms
    );
    let journal_path = ResumeJournal::path_for(file);
    let journal = ResumeJournal::load(&journal_path, len, span)?.unwrap_or(ResumeJournal {
        content_len: len,
        span,
        parts: Vec::new(),
        maps: Vec::new(),
        unpadded: s.padding == Padding::None,
    });
    if journal.unpadded != (s.padding == Padding::None) {
        return Err(format!(
            "an unfinished upload of this file was padded the other way: rerun as before, or \
             remove {}",
            journal_path.display()
        ));
    }
    // The whole is checked before anything is sent; a resumed upload pays
    // only for the parts still to register (and the maps).
    let missing = journal.missing().len() as u64;
    let owed = quote
        .fee_atoms
        .saturating_mul(missing.saturating_add(1))
        .div_ceil(quote.parts.saturating_add(1));
    // Three rows in 64 are under a twentieth of a full group; a short last
    // group pays up to a whole segment a row.
    let owed = match s.outer {
        Some(rows) => {
            // Coding and sealing add less than the room a part leaves.
            let of = |bytes: u64| {
                Layout::new(bytes.saturating_add(max - span), &Profile::P0, rows)
                    .and_then(|l| l.parity_len())
            };
            let whole = quote.parts.saturating_sub(1);
            let last = len.saturating_sub(whole.saturating_mul(span));
            let bytes = of(span)
                .and_then(|p| p.checked_mul(whole)?.checked_add(of(last)?))
                .ok_or("the parity is too long")?;
            let parity = s.plan(bytes, lifetime)?;
            println!(
                "and the parity of its parts, fee {} atoms",
                parity.fee_atoms
            );
            owed.saturating_add(parity.fee_atoms)
        }
        None => owed,
    };
    covers(owed, s.spendable()?)?;
    Ok(Ready {
        plan,
        journal,
        journal_path,
        len,
    })
}

/// A public file longer than one object as parts under a map, for a door
/// that lists it itself: registered and delivered when this returns. Run
/// again, it registers nothing twice.
pub(super) fn publish_composite(
    s: &mut Session,
    file: &Path,
    lifetime: Lifetime,
) -> Result<(ContentId, ObjectKey), String> {
    let mut r = ready(s, file, false, lifetime)?;
    let laid = lay_composite(s, file, &r.plan, None, &mut r.journal, false)?;
    for child in &laid.deliver {
        deliver_one(s, file, child, r.plan.space)?;
    }
    let _ = std::fs::remove_file(&r.journal_path);
    Ok((laid.id, laid.top))
}

/// `bud storage put` of a file longer than one object.
pub(super) fn put_composite(
    s: &mut Session,
    file: &Path,
    how: &PutHow,
    name: &str,
    kind: &str,
) -> Result<(), String> {
    let sealed = !how.public;
    let Ready {
        plan,
        mut journal,
        journal_path,
        len,
    } = ready(s, file, sealed, how.lifetime)?;
    let (mut cat, head) = s.load_catalog()?;
    let index = cat.next_index(s.device);
    let top_key = sealed.then(|| s.root.content_key(s.device, index));
    let laid = lay_composite(s, file, &plan, top_key.as_ref(), &mut journal, false)?;
    let visibility = if sealed {
        EntryVisibility::Sealed
    } else {
        EntryVisibility::Public
    };
    let nft = if how.mint {
        Some(s.mint_and_bind(&laid.top, name, visibility)?)
    } else {
        None
    };
    cat.append(
        s.device,
        CatalogOp::Add(CatalogEntry {
            device: s.device,
            index,
            object: laid.top,
            name: name.to_owned(),
            kind: kind.to_owned(),
            visibility,
            len,
            nft,
        }),
    )
    .map_err(|e| e.to_string())?;
    let mut pending = Vec::new();
    let cat_prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    for r in &laid.deliver {
        deliver_one(s, file, r, plan.space)?;
    }
    s.finish_catalog(&cat_prepared, head)?;
    let _ = std::fs::remove_file(&journal_path);
    println!("object: {}", hex::encode(laid.top));
    Ok(())
}

/// `bud storage deliver` of a composite the catalog lists: nothing is
/// registered again; every part and map is coded again from the file and
/// its journal, and delivered.
pub(super) fn deliver_composite(
    s: &mut Session,
    file: &Path,
    entry: &CatalogEntry,
) -> Result<(), String> {
    let sealed = entry.visibility == EntryVisibility::Sealed;
    let journal_path = ResumeJournal::path_for(file);
    let mut journal = ResumeJournal::load(&journal_path, entry.len, s.part_len(sealed)?)?
        .ok_or("no unfinished upload of this file: its journal is gone or for another file")?;
    if journal.unpadded {
        s.padding = Padding::None;
    }
    let (plan, _) = s.plan_composite(entry.len, sealed, Lifetime::Epochs(1))?;
    let top_key = sealed.then(|| s.root.content_key(entry.device, entry.index));
    let laid = lay_composite(s, file, &plan, top_key.as_ref(), &mut journal, true)?;
    if laid.top != entry.object {
        return Err(format!(
            "{} does not rebuild {}",
            file.display(),
            hex::encode(entry.object)
        ));
    }
    for r in &laid.deliver {
        deliver_one(s, file, r, plan.space)?;
    }
    let _ = std::fs::remove_file(&journal_path);
    Ok(())
}

/// Renew `object` to end at epoch `end`: the maps it stands on first, from
/// the inside out, since a map base must already outlive the map renewed
/// over it; the bases that are not maps are extended by the chain with it.
/// A base outlives what stands on it, so no renewal here is longer than the
/// `most` epochs `object` itself is extended by.
pub(super) fn renew_to(
    s: &mut Session,
    object: &ObjectKey,
    end: u64,
    most: u64,
    depth: u8,
) -> Result<(), String> {
    if depth > composite::MAX_LEVELS {
        return Err("maps stand at most three deep".into());
    }
    let answer = s.object_answer(object)?;
    let expires = answer
        .get("expires_at_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{} is not live", hex::encode(object)))?;
    if answer.get("bases").is_some_and(|b| !b.is_null()) {
        for base in s.map_bases(object)? {
            let inner = s.object_answer(&base)?;
            if inner.get("bases").is_some_and(|b| !b.is_null()) {
                renew_to(s, &base, end, most, depth + 1)?;
            }
        }
    }
    if expires >= end {
        return Ok(());
    }
    let extra_epochs = end - expires;
    if extra_epochs > most {
        return Err(format!(
            "the node asks {extra_epochs} epochs for {} where {most} were asked for: not signed",
            hex::encode(object)
        ));
    }
    s.register_and_wait(BudTx::RenewObject {
        object: *object,
        extra_epochs,
        max_fee: None,
    })
}

/// Hand every holder of a registered child its shares.
fn deliver_one(
    s: &mut Session,
    file: &Path,
    r: &Registered,
    space: SpacePlan,
) -> Result<(), String> {
    match &r.source {
        Source::Foreign => Ok(()),
        Source::Map(prepared) => s.deliver(prepared, &r.child.key),
        Source::Part {
            commitment,
            offset,
            len,
            salt,
            key,
        } => {
            let limits = *s.limits()?;
            let range = FileRange::open(file, *offset, *len).map_err(|e| e.to_string())?;
            let film = Film::waiting(s, &r.child.key)?;
            let spool = (s.state_dir.as_path(), s.padding);
            let stream = match &film {
                Some(film) => film.upload(s, &range, key.clone().zip(*salt), space)?,
                None => code_part(&range, key.as_ref(), *salt, &limits, space, spool)?,
            };
            let (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
            if record.commitment != *commitment {
                return Err("the file no longer rebuilds a part it registered".into());
            }
            s.deliver_stream(&stream, &record.commitment, &r.child.key, &roots)?;
            if film.is_some() {
                let _ = std::fs::remove_file(super::film::kept(s, &r.child.key));
            }
            // A part keeps its parity like any object; the maps are small
            // and are what `renew` and `deliver` rebuild from the parts.
            let answer = s.call(
                "bud_storageGetObject",
                json!({ "object": hex::encode(r.child.key) }),
            )?;
            match s.outer.or_else(|| super::outer_rows(&answer)) {
                Some(rows) => s.put_outer(&stream, &record, &r.child.key, rows),
                None => Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_journaled_part_stands_only_for_the_bytes_and_key_that_made_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("big.bin");
        let limits = budlum_core::bud::limits::BudLimits::default();
        let salt = Some([7u8; 32]);
        let code = |key: u8| {
            let range = FileRange::open(&file, 0, 4096).unwrap();
            let key = ContentKey([key; 32]);
            let stream = code_part(
                &range,
                Some(&key),
                salt,
                &limits,
                SpacePlan::from(64),
                (dir.path(), Padding::None),
            )
            .unwrap();
            stream.record().unwrap().0.commitment
        };
        std::fs::write(&file, vec![1u8; 4096]).unwrap();
        let journaled = code(1);
        assert_eq!(code(1), journaled, "an untouched file resumes");
        // A new catalog index makes another key.
        assert_ne!(code(2), journaled);
        // An edit that keeps the length.
        std::fs::write(&file, vec![2u8; 4096]).unwrap();
        assert_ne!(code(1), journaled);
    }

    #[test]
    fn a_map_over_maps_spools_each_one_apart() {
        let dir = Path::new("state");
        assert_ne!(map_spool(dir, &[1; 32]), map_spool(dir, &[2; 32]));
        assert_eq!(map_spool(dir, &[1; 32]).parent(), Some(dir));
    }

    #[test]
    fn put_refuses_before_registering_when_the_balance_cannot_cover_the_whole() {
        assert!(covers(100, 100).is_ok());
        let refusal = covers(101, 100).unwrap_err();
        assert!(refusal.contains("nothing was registered"), "{refusal}");
    }
}
