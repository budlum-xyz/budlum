//! `bud storage put --dedup | --ref <object> | --ref-file <file>:<object>`:
//! a content stored as a reference map over what it repeats, of itself or
//! of named public objects, when that costs less than storing it alone.
//!
//! The named objects are read as streams (a local copy is checked against
//! its record's content id first and the network is not asked); every
//! repeat is verified byte for byte before it becomes a copy.

use super::{
    check_lifetime, parse_key, CatalogEntry, CatalogOp, ContentKey, EntryVisibility, FileSource,
    ObjectKey, PutHow, Reopen, Session, StreamUpload, Value,
};
use budlum_core::bud::composite::refs::{
    find_runs, layout_map, map_pays, FileAt, NamedBase, RandomRead, Spliced,
};
use budlum_core::bud::composite::{
    leaf_key, needs_parts, part_span, public_object_bound, sealed_object_bound, CompositeShape,
    MapPlan,
};
use budlum_core::bud::content_id::{ContentIdKind, PublicHasher};
use budlum_core::bud::fees::fee_bound;
use budlum_core::bud::limits::Profile;
use budlum_core::bud::pipeline::{
    fresh_sealed_salt, prepare_public_map, prepare_sealed_map, SpacePlan,
};
use budlum_core::bud::reference::SketchBuilder;
use budlum_core::bud::tx::BudTx;
use serde_json::json;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// What a referenced upload names.
pub(super) struct RefArgs {
    /// Look for repeats inside the content.
    pub dedup: bool,
    /// Public objects to copy from, read from the network.
    pub refs: Vec<ObjectKey>,
    /// Public objects to copy from, read from a local copy.
    pub ref_files: Vec<(PathBuf, ObjectKey)>,
    /// Content bytes of the similarity index's candidates read at most.
    pub budget: u64,
}

/// Whether a public upload of `len` bytes asks the similarity index for
/// bases: content up to one codec block takes the single-base derivative
/// path, which stays as it was.
pub(super) const fn wants_discovery(public: bool, len: u64, budget: u64) -> bool {
    public && budget > 0 && len > bud_codec::MAX_BLOCK_BYTES
}

/// The candidates of a `bud_storageFindBase` answer, in its order (most
/// shared features first), whose content lengths add up to at most `budget`.
pub(super) fn within_budget(answer: &Value, budget: u64) -> Vec<ObjectKey> {
    let mut left = budget;
    let mut out = Vec::new();
    for c in answer
        .get("candidates")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let (Some(len), Some(key)) = (
            c.get("content_len").and_then(Value::as_u64),
            c.get("object")
                .and_then(Value::as_str)
                .and_then(|h| parse_key(h).ok()),
        ) else {
            continue;
        };
        if len > left || out.contains(&key) {
            continue;
        }
        left -= len;
        out.push(key);
    }
    out
}

/// Parse `--ref-file <file>:<object>`.
pub(super) fn parse_ref_file(raw: &str) -> Result<(PathBuf, ObjectKey), String> {
    let (path, object) = raw
        .rsplit_once(':')
        .ok_or("--ref-file takes <file>:<object commitment>")?;
    Ok((PathBuf::from(path), parse_key(object)?))
}

/// A named base read locally: the file, its key and digest.
struct LocalBase {
    path: PathBuf,
    base: NamedBase,
    /// A spool file this run wrote, removed at the end.
    spooled: bool,
}

/// The content id of the file at `path`, in one pass.
pub(super) fn public_id(path: &Path) -> Result<budlum_core::bud::content_id::ContentId, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = PublicHasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
    Ok(hasher.finish())
}

impl Session {
    /// The similarity index's bases for `file`, within `budget` content
    /// bytes, that can stand under a map: live and custody confirmed. A node
    /// without the index answers none.
    fn discover(&self, file: &Path, budget: u64) -> Result<Vec<ObjectKey>, String> {
        let mut reader =
            std::fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let mut builder = SketchBuilder::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            builder.update(buf.get(..n).unwrap_or_default());
        }
        let Some(sketch) = builder.finish() else {
            return Ok(Vec::new());
        };
        let Ok(answer) = self.call(
            "bud_storageFindBase",
            json!({ "sketch": hex::encode(sketch.0) }),
        ) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut left = budget;
        for key in within_budget(&answer, budget) {
            let held = self.call(
                "bud_storageGetObject",
                json!({ "object": hex::encode(key) }),
            )?;
            let live = held.get("status").and_then(Value::as_str) == Some("live");
            let confirmed = held.get("custody_confirmed").and_then(Value::as_bool) == Some(true);
            if !(live && confirmed) {
                continue;
            }
            // The index only claims a length; the record names the one that
            // will be downloaded.
            let len = self.record_of(&key)?.0.content_id.len;
            if len <= left {
                left -= len;
                out.push(key);
            }
        }
        Ok(out)
    }

    /// Each named base as a local file: a given copy checked against its
    /// record, or the base viewed from the network into a spool file.
    fn local_bases(&self, args: &RefArgs, found: &[ObjectKey]) -> Result<Vec<LocalBase>, String> {
        let mut out = Vec::new();
        for (path, key) in &args.ref_files {
            let (record, _) = self.record_of(key)?;
            if record.content_id.kind != ContentIdKind::Public {
                return Err(format!(
                    "{} is sealed: only public objects are named",
                    hex::encode(key)
                ));
            }
            let id = public_id(path)?;
            if id.digest != record.content_id.digest || id.len != record.content_id.len {
                return Err(format!(
                    "{} is not the content of {}",
                    path.display(),
                    hex::encode(key)
                ));
            }
            out.push(LocalBase {
                path: path.clone(),
                base: NamedBase {
                    key: *key,
                    digest: id.digest,
                },
                spooled: false,
            });
        }
        let named: Vec<ObjectKey> = args.ref_files.iter().map(|(_, k)| *k).collect();
        let mut viewed: Vec<ObjectKey> = Vec::new();
        for key in args.refs.iter().chain(found) {
            if named.contains(key) || viewed.contains(key) {
                continue;
            }
            viewed.push(*key);
            let (record, _) = self.record_of(key)?;
            if record.content_id.kind != ContentIdKind::Public {
                return Err(format!(
                    "{} is sealed: only public objects are named",
                    hex::encode(key)
                ));
            }
            let path = self.state_dir.join(format!(
                ".bud-ref-{}",
                hex::encode(key.get(..8).unwrap_or_default())
            ));
            let len = self.view_into(key, None, &path)?;
            if len != record.content_id.len {
                return Err(format!("{} did not view whole", hex::encode(key)));
            }
            out.push(LocalBase {
                path,
                base: NamedBase {
                    key: *key,
                    digest: record.content_id.digest,
                },
                spooled: true,
            });
        }
        Ok(out)
    }
}

/// One coded part of the stored stream.
struct Part {
    base: NamedBase,
    start: u64,
    len: u64,
    key: Option<ContentKey>,
    salt: Option<[u8; 32]>,
    record: super::ObjectRecord,
}

/// What a referenced upload reads at every step.
struct RefJob<'a> {
    file: &'a Path,
    how: &'a PutHow,
    name: &'a str,
    kind: &'a str,
    dedup: bool,
    sealed: bool,
    len: u64,
    /// What storing the content alone costs, in atoms.
    alone: u64,
    span: u64,
    limits: budlum_core::bud::limits::BudLimits,
    space: SpacePlan,
    lifetime_epochs: u64,
}

/// A map laid over a content: its parts, the map itself, and the stretches
/// of the content the parts store.
struct RefLaid {
    parts: Vec<Part>,
    map: MapPlan,
    prepared: budlum_core::bud::pipeline::PreparedUpload,
    stretches: Vec<(u64, u64)>,
}

/// `bud storage put` with references. Falls back to storing the content
/// alone (returning `false`) when the map would not pay.
pub(super) fn put_referenced(
    s: &mut Session,
    file: &Path,
    how: &PutHow,
    name: &str,
    kind: &str,
    args: &RefArgs,
) -> Result<bool, String> {
    let sealed = !how.public;
    if sealed && !(args.refs.is_empty() && args.ref_files.is_empty()) {
        return Err("a sealed upload names no public object: use --public with --ref".into());
    }
    let source =
        FileSource::open(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let len = source.content_len();
    let max = s.limits()?.max_object_bytes;
    let plan = s.plan(len.min(max), how.lifetime)?;
    check_lifetime(&plan)?;
    // Stored alone, a long file goes as parts under a map of its own.
    let alone = if needs_parts(len, max) {
        s.plan_composite(len, sealed, how.lifetime)?
            .1
            .ok_or("the node did not price the parts: it predates composite plans")?
            .fee_atoms
    } else {
        plan.fee_atoms
    };
    let job = RefJob {
        file,
        how,
        name,
        kind,
        dedup: args.dedup,
        sealed,
        len,
        alone,
        span: part_span(max, sealed).map_err(|e| e.to_string())?,
        limits: *s.limits()?,
        space: plan.space,
        lifetime_epochs: plan.lifetime_epochs,
    };
    let found = if wants_discovery(how.public, len, args.budget) {
        let found = s.discover(file, args.budget)?;
        println!(
            "the similarity index names {} base(s) within {} bytes",
            found.len(),
            args.budget
        );
        found
    } else {
        Vec::new()
    };
    if !args.dedup && args.refs.is_empty() && args.ref_files.is_empty() && found.is_empty() {
        return Ok(false);
    }
    let bases = s.local_bases(args, &found)?;
    let result = store_as_map(s, &job, &source, &bases);
    for b in &bases {
        if b.spooled {
            let _ = std::fs::remove_file(&b.path);
        }
    }
    result
}

/// The content as a map over what it repeats, when that pays.
fn store_as_map(
    s: &mut Session,
    job: &RefJob<'_>,
    source: &FileSource,
    bases: &[LocalBase],
) -> Result<bool, String> {
    let len = job.len;
    let ref_sources: Vec<FileSource> = bases
        .iter()
        .map(|b| FileSource::open(&b.path).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let mut ref_at: Vec<FileAt> = bases
        .iter()
        .map(|b| FileAt::open(&b.path).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let refs: Vec<&dyn Reopen> = ref_sources.iter().map(|r| -> &dyn Reopen { r }).collect();
    let mut refs_at: Vec<&mut dyn RandomRead> = ref_at
        .iter_mut()
        .map(|r| -> &mut dyn RandomRead { r })
        .collect();
    let mut content_at = FileAt::open(job.file).map_err(|e| e.to_string())?;
    let layout = find_runs(source, &mut content_at, &refs, &mut refs_at, job.dedup)
        .map_err(|e| format!("reading for repeats: {e}"))?;
    let stored = layout.stored();
    let self_copies = layout.pieces.iter().any(|p| {
        matches!(
            p,
            budlum_core::bud::composite::refs::Piece::Copy {
                from: budlum_core::bud::composite::refs::Origin::Itself(_),
                ..
            }
        )
    });
    println!(
        "{} of {len} bytes repeat {}: {stored} bytes to store",
        len - stored,
        if job.dedup {
            "within the file or the named objects"
        } else {
            "the named objects"
        }
    );
    if stored == len {
        println!("nothing repeats: stored as usual");
        return Ok(false);
    }
    // Stored bytes go into parts when the content copies itself or they
    // exceed one object; otherwise they are the map's literals.
    let use_parts = self_copies || stored > job.span;
    let (cat, head) = s.load_catalog()?;
    let index = cat.next_index(s.device);
    let top = job.sealed.then(|| s.root.content_key(s.device, index));
    let stretches = layout.stretches();
    let parts = if use_parts {
        let Some(parts) = code_parts(s, job, &stretches, stored, top.as_ref())? else {
            return Ok(false);
        };
        parts
    } else {
        Vec::new()
    };
    let named: Vec<NamedBase> = bases.iter().map(|b| b.base).collect();
    let part_bases: Vec<NamedBase> = parts.iter().map(|p| p.base).collect();
    let map: MapPlan = layout_map(&layout, &mut content_at, &part_bases, job.span, &named)
        .map_err(|e| e.to_string())?;
    let prepared = match &top {
        Some(t) => prepare_sealed_map(
            &map.payload,
            t,
            fresh_sealed_salt(),
            &map.bases,
            &job.limits,
            job.space,
        ),
        None => prepare_public_map(
            map.payload.clone(),
            public_id(job.file)?,
            &map.bases,
            &Profile::P0,
            job.space,
        ),
    }
    .map_err(|e| format!("coding the map: {e:?}"))?;
    let laid = RefLaid {
        parts,
        map,
        prepared,
        stretches,
    };
    let total = map_way_fee(s, job, &laid)?;
    let pays = map_pays(total, job.alone, false);
    println!(
        "as a map: {total} atoms ({} parts); alone: {} atoms: {}",
        laid.parts.len(),
        job.alone,
        if pays {
            "stored as a map"
        } else {
            "the map does not pay, stored alone"
        }
    );
    if !pays {
        return Ok(false);
    }
    super::composite_put::covers(total, s.spendable()?)?;
    register_and_deliver(s, job, (cat, head, index), &laid)?;
    Ok(true)
}

/// The parts the stored bytes go into, each coded; `None` when they need
/// more than one map.
fn code_parts(
    s: &Session,
    job: &RefJob<'_>,
    stretches: &[(u64, u64)],
    stored: u64,
    top: Option<&ContentKey>,
) -> Result<Option<Vec<Part>>, String> {
    let shape = CompositeShape::of(stored, job.span).map_err(|e| e.to_string())?;
    if shape.levels > 1 {
        println!("{} parts exceed one map: stored as usual", shape.parts);
        return Ok(None);
    }
    let mut parts: Vec<Part> = Vec::new();
    let mut start = 0u64;
    for i in 0..shape.parts {
        let plen = job.span.min(stored - start);
        let spliced = Spliced::new(job.file, stretches.to_vec(), start, plen);
        let key = top.map(|t| leaf_key(t, &shape, i));
        let salt = key.as_ref().map(|_| fresh_sealed_salt());
        let stream = code(s, &spliced, key.as_ref(), salt, &job.limits, job.space)?;
        let (record, _) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
        parts.push(Part {
            base: NamedBase {
                key: record.commitment,
                digest: record.content_id.digest,
            },
            start,
            len: plen,
            key,
            salt,
            record,
        });
        start += plen;
    }
    Ok(Some(parts))
}

/// The map's way: its parts, its own storage, its bases' extension and its
/// reference share, as the node prices them.
fn map_way_fee(s: &mut Session, job: &RefJob<'_>, laid: &RefLaid) -> Result<u64, String> {
    let mut parts_fee = 0u64;
    for p in &laid.parts {
        let bound = if job.sealed {
            sealed_object_bound(p.len)
        } else {
            public_object_bound(p.len)
        };
        parts_fee = parts_fee.saturating_add(s.plan(bound, job.how.lifetime)?.fee_atoms);
    }
    let mut request = json!({
        "object_len": laid.prepared.record.object_len,
        "map_bases": laid.map.bases.iter().map(hex::encode).collect::<Vec<_>>(),
        "owner": hex::encode(s.key.address().0),
        "map_content_len": job.len,
        "sealed": job.sealed,
    });
    let (field, value) = job.how.lifetime.request_field();
    if let Some(map) = request.as_object_mut() {
        map.insert(field.to_string(), json!(value));
        map.insert("class".to_owned(), json!(s.class.name()));
    }
    let answer = s.call("bud_storagePlan", request)?;
    let item = |name: &str| {
        answer
            .pointer(&format!("/map_fees/{name}"))
            .and_then(Value::as_u64)
    };
    let map_fee = ["storage", "extensions", "reference_share"]
        .iter()
        .map(|n| item(n).unwrap_or(0))
        .sum::<u64>();
    println!("the parts cost {parts_fee} atoms, the map {map_fee}");
    Ok(parts_fee.saturating_add(map_fee))
}

/// Register the parts and the map, add the map to the catalog, and deliver
/// every part and the map to their holders.
fn register_and_deliver(
    s: &mut Session,
    job: &RefJob<'_>,
    (mut cat, head, index): (super::Catalog, Option<ObjectKey>, u64),
    laid: &RefLaid,
) -> Result<(), String> {
    for p in &laid.parts {
        let fee = s
            .plan(
                p.record.object_len,
                super::Lifetime::Epochs(job.lifetime_epochs),
            )?
            .fee_atoms;
        let hash = s.send_bud(BudTx::RegisterObject {
            record: p.record.clone(),
            lifetime_epochs: job.lifetime_epochs,
            gateway: None,
            max_fee: Some(fee_bound(fee)),
            ticket: None,
        })?;
        s.wait_included(&[hash])?;
    }
    let hash = s.send_bud(BudTx::RegisterMap {
        record: laid.prepared.record.clone(),
        bases: laid.map.bases.clone(),
        parts: laid.map.parts.clone(),
        lifetime_epochs: job.lifetime_epochs,
        gateway: None,
        max_fee: None,
        ticket: None,
    })?;
    s.wait_included(&[hash])?;
    let object = s.settled_key(&laid.prepared.record.commitment)?;
    let visibility = if job.sealed {
        EntryVisibility::Sealed
    } else {
        EntryVisibility::Public
    };
    let nft = if job.how.mint {
        Some(s.mint_and_bind(&object, job.name, visibility)?)
    } else {
        None
    };
    cat.append(
        s.device,
        CatalogOp::Add(CatalogEntry {
            device: s.device,
            index,
            object,
            name: job.name.to_owned(),
            kind: job.kind.to_owned(),
            visibility,
            len: job.len,
            nft,
        }),
    )
    .map_err(|e| e.to_string())?;
    let mut pending = Vec::new();
    let cat_prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    for p in &laid.parts {
        let spliced = Spliced::new(job.file, laid.stretches.clone(), p.start, p.len);
        let stream = code(s, &spliced, p.key.as_ref(), p.salt, &job.limits, job.space)?;
        let (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
        if record.commitment != p.base.key {
            return Err("the file changed while it was uploaded".into());
        }
        s.deliver_stream(&stream, &record.commitment, &p.base.key, &roots)?;
    }
    s.deliver(&laid.prepared, &object)?;
    s.finish_catalog(&cat_prepared, head)?;
    let _ = std::io::stdout().flush();
    println!("object: {}", hex::encode(object));
    Ok(())
}

/// A part's coding, with its key and salt when sealed.
fn code<'a>(
    s: &Session,
    spliced: &'a Spliced,
    key: Option<&ContentKey>,
    salt: Option<[u8; 32]>,
    limits: &budlum_core::bud::limits::BudLimits,
    space: SpacePlan,
) -> Result<StreamUpload<'a>, String> {
    match (key, salt) {
        (Some(k), Some(salt)) => {
            StreamUpload::sealed(spliced, k, salt, &Profile::P0, limits, space, &s.state_dir)
                .and_then(|stream| stream.padded(s.padding))
        }
        _ => StreamUpload::public(spliced, &Profile::P0, limits, space, &s.state_dir),
    }
    .map_err(|e| format!("coding a part: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::{parse_ref_file, wants_discovery, within_budget};
    use serde_json::json;

    #[test]
    fn the_index_candidates_read_stay_within_the_reference_budget() {
        let key = |b: u8| hex::encode([b; 32]);
        let answer = json!({ "candidates": [
            { "object": key(1), "content_len": 200, "shared": 3 },
            { "object": key(2), "content_len": 100, "shared": 2 },
            { "object": key(3), "content_len": 60, "shared": 2 },
            { "object": key(1), "content_len": 200, "shared": 1 },
            { "object": "not hex", "content_len": 1, "shared": 1 },
        ]});
        assert_eq!(within_budget(&answer, 260), vec![[1; 32], [3; 32]]);
        // A candidate too long for what is left is passed over; a shorter
        // one after it still fits.
        assert_eq!(within_budget(&answer, 99), vec![[3; 32]]);
        assert_eq!(within_budget(&answer, 59), Vec::<[u8; 32]>::new());
        assert!(within_budget(&json!({}), u64::MAX).is_empty());
        let block = bud_codec::MAX_BLOCK_BYTES;
        assert!(wants_discovery(true, block + 1, 1));
        assert!(!wants_discovery(true, block, 1 << 28));
        assert!(!wants_discovery(false, block + 1, 1 << 28));
        assert!(!wants_discovery(true, block + 1, 0));
    }

    #[test]
    fn a_ref_file_names_its_local_copy_and_its_object() {
        let object = "ab".repeat(32);
        let (path, key) = parse_ref_file(&format!("dir/a:b.bin:{object}")).unwrap();
        assert_eq!(path, std::path::PathBuf::from("dir/a:b.bin"));
        assert_eq!(key, [0xab; 32]);
        assert!(parse_ref_file("no-object").is_err());
        assert!(parse_ref_file("file:not-hex").is_err());
    }
}
