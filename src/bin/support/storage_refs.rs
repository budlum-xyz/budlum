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
use budlum_core::bud::limits::Profile;
use budlum_core::bud::pipeline::{fresh_sealed_salt, prepare_public_map, prepare_sealed_map};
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
fn public_id(path: &Path) -> Result<budlum_core::bud::content_id::ContentId, String> {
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
    /// Each named base as a local file: a given copy checked against its
    /// record, or the base viewed from the network into a spool file.
    fn local_bases(&self, args: &RefArgs) -> Result<Vec<LocalBase>, String> {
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
        for key in &args.refs {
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

/// `bud storage put` with references. Falls back to storing the content
/// alone (returning `false`) when the map would not pay.
#[allow(clippy::too_many_lines)]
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
    let limits = *s.limits()?;
    // Stored alone, a long file goes as parts under a map of its own.
    let alone = if needs_parts(len, max) {
        s.plan_composite(len, sealed, how.lifetime)?
            .1
            .ok_or("the node did not price the parts: it predates composite plans")?
            .fee_atoms
    } else {
        plan.fee_atoms
    };
    let span = part_span(max, sealed).map_err(|e| e.to_string())?;
    let bases = s.local_bases(args)?;
    let result = (|| -> Result<bool, String> {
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
        let mut content_at = FileAt::open(file).map_err(|e| e.to_string())?;
        let layout = find_runs(&source, &mut content_at, &refs, &mut refs_at, args.dedup)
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
            if args.dedup {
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
        let use_parts = self_copies || stored > span;
        let (mut cat, head) = s.load_catalog()?;
        let index = cat.next_index(s.device);
        let top = sealed.then(|| s.root.content_key(s.device, index));
        let stretches = layout.stretches();
        let mut parts: Vec<Part> = Vec::new();
        if use_parts {
            let shape = CompositeShape::of(stored, span).map_err(|e| e.to_string())?;
            if shape.levels > 1 {
                println!("{} parts exceed one map: stored as usual", shape.parts);
                return Ok(false);
            }
            let mut start = 0u64;
            for i in 0..shape.parts {
                let plen = span.min(stored - start);
                let spliced = Spliced::new(file, stretches.clone(), start, plen);
                let key = top.as_ref().map(|t| leaf_key(t, &shape, i));
                let salt = key.as_ref().map(|_| fresh_sealed_salt());
                let stream = code(
                    s,
                    &spliced,
                    key.as_ref(),
                    salt,
                    &limits,
                    plan.symbols_per_segment,
                )?;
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
        }
        let named: Vec<NamedBase> = bases.iter().map(|b| b.base).collect();
        let part_bases: Vec<NamedBase> = parts.iter().map(|p| p.base).collect();
        let map: MapPlan = layout_map(&layout, &mut content_at, &part_bases, span, &named)
            .map_err(|e| e.to_string())?;
        let prepared = match &top {
            Some(t) => prepare_sealed_map(
                &map.payload,
                t,
                fresh_sealed_salt(),
                &map.bases,
                &limits,
                plan.symbols_per_segment,
            ),
            None => prepare_public_map(
                map.payload.clone(),
                public_id(file)?,
                &map.bases,
                &Profile::P0,
                plan.symbols_per_segment,
            ),
        }
        .map_err(|e| format!("coding the map: {e:?}"))?;
        // The map's way: its parts, its own storage, its bases' extension
        // and its reference share; against storing the content alone.
        let mut parts_fee = 0u64;
        for p in &parts {
            let bound = if sealed {
                sealed_object_bound(p.len)
            } else {
                public_object_bound(p.len)
            };
            parts_fee = parts_fee.saturating_add(s.plan(bound, how.lifetime)?.fee_atoms);
        }
        let mut request = json!({
            "object_len": prepared.record.object_len,
            "map_bases": map.bases.iter().map(hex::encode).collect::<Vec<_>>(),
            "owner": hex::encode(s.key.address().0),
            "map_content_len": len,
            "sealed": sealed,
        });
        let (field, value) = how.lifetime.request_field();
        request[field] = json!(value);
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
        let total = parts_fee.saturating_add(map_fee);
        let pays = map_pays(total, alone, false);
        println!(
            "as a map: {total} atoms ({} parts {parts_fee}, map {map_fee}); alone: {alone} atoms: {}",
            parts.len(),
            if pays { "stored as a map" } else { "the map does not pay, stored alone" }
        );
        if !pays {
            return Ok(false);
        }
        super::composite_put::covers(total, s.spendable()?)?;
        for p in &parts {
            let hash = s.send_bud(BudTx::RegisterObject {
                record: p.record.clone(),
                lifetime_epochs: plan.lifetime_epochs,
                gateway: None,
            })?;
            s.wait_included(&[hash])?;
        }
        let hash = s.send_bud(BudTx::RegisterMap {
            record: prepared.record.clone(),
            bases: map.bases.clone(),
            parts: map.parts.clone(),
            lifetime_epochs: plan.lifetime_epochs,
            gateway: None,
        })?;
        s.wait_included(&[hash])?;
        let object = prepared.record.commitment;
        let visibility = if sealed {
            EntryVisibility::Sealed
        } else {
            EntryVisibility::Public
        };
        let nft = if how.mint {
            Some(s.mint_and_bind(&object, name, visibility)?)
        } else {
            None
        };
        cat.append(
            s.device,
            CatalogOp::Add(CatalogEntry {
                device: s.device,
                index,
                object,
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
        for p in &parts {
            let spliced = Spliced::new(file, stretches.clone(), p.start, p.len);
            let stream = code(
                s,
                &spliced,
                p.key.as_ref(),
                p.salt,
                &limits,
                plan.symbols_per_segment,
            )?;
            let (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
            if record.commitment != p.base.key {
                return Err("the file changed while it was uploaded".into());
            }
            s.deliver_stream(&stream, &record.commitment, &roots)?;
        }
        s.deliver(&prepared)?;
        s.finish_catalog(&cat_prepared, head)?;
        let _ = std::io::stdout().flush();
        println!("object: {}", hex::encode(object));
        Ok(true)
    })();
    for b in &bases {
        if b.spooled {
            let _ = std::fs::remove_file(&b.path);
        }
    }
    result
}

/// A part's coding, with its key and salt when sealed.
fn code<'a>(
    s: &Session,
    spliced: &'a Spliced,
    key: Option<&ContentKey>,
    salt: Option<[u8; 32]>,
    limits: &budlum_core::bud::limits::BudLimits,
    symbols_per_segment: u32,
) -> Result<StreamUpload<'a>, String> {
    match (key, salt) {
        (Some(k), Some(salt)) => StreamUpload::sealed(
            spliced,
            k,
            salt,
            &Profile::P0,
            limits,
            symbols_per_segment,
            &s.state_dir,
        ),
        _ => StreamUpload::public(
            spliced,
            &Profile::P0,
            limits,
            symbols_per_segment,
            &s.state_dir,
        ),
    }
    .map_err(|e| format!("coding a part: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::parse_ref_file;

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
