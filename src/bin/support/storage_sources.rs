//! What the wallet's sealed contents lean on.
//!
//! A sealed QR video names what it leans on inside its seal, so the chain
//! cannot keep the order a public one gets for free. The catalog holds the
//! edges ([`CatalogOp::Leans`]) and this module keeps the order: a source
//! does not go before what leans on it was written again, what leaves the
//! wallet opens with nothing but itself, and `bud storage keep` renews,
//! copies and samples the sources once a month.

use super::film::{AtHand, FilmHow, LeftBehind};
use super::{
    code, parse_key, unix_now, write_private, BudTx, CatalogEntry, CatalogOp, CatalogView,
    EntryVisibility, FileSource, Lifetime, ObjectKey, Reopen, Session, TempFile, Value,
};
use budlum_core::bud::client::{self, Cutter};
use budlum_core::bud::film::{VideoHasher, MAX_SOURCES};
use budlum_core::bud::fountain::SegmentEncoder;
use budlum_core::bud::pipeline::{code_committed, SpacePlan};
use budlum_core::bud::reference::traces::TraceIndex;
use budlum_core::bud::source_life::{unanswered, Leaning, COPY_DAYS, LOOK_DAYS};
use budlum_core::bud::stream::fetch_verified_segment;
use budlum_core::bud::PipelineError;
use budlum_core::socialfi::derive_bud_nft_id;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::Instant;

/// Contents the device keeps the traces of.
const MOST_TRACED: usize = 4_096;

/// The traces of the wallet's own contents, on this device only: asked of
/// the network they would tell what is under the seal.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct OwnTraces(Vec<(String, LeftBehind)>);

fn name_of(path: &Path) -> Result<budlum_core::bud::film::FilmName, String> {
    let bad = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut file = std::fs::File::open(path).map_err(bad)?;
    let mut hasher = VideoHasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(bad)?;
        if n == 0 {
            return Ok(hasher.name());
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
}

/// How many videos stand under `object`.
fn row_of(view: &CatalogView, object: &ObjectKey) -> usize {
    let mut row = 0;
    let mut rung = vec![*object];
    while row <= MAX_SOURCES * 4 {
        rung = rung
            .iter()
            .filter_map(|k| view.leaning.get(k))
            .flat_map(|(_, sources)| sources.iter().copied())
            .collect();
        rung.sort_unstable();
        rung.dedup();
        if rung.is_empty() {
            break;
        }
        row += 1;
    }
    row
}

/// The catalog's edges as the order of leaving reads them.
fn leaning(view: &CatalogView, ends: &dyn Fn(&ObjectKey) -> u64) -> Leaning {
    let mut out = Leaning::default();
    for (object, (_, sources)) in &view.leaning {
        out.holds(*object, sources.clone(), ends(object));
        for source in sources {
            if view.leaning.contains_key(source) {
                continue;
            }
            if view.entries.contains_key(source) {
                out.holds(*source, Vec::new(), ends(source));
            } else {
                out.sees(*source, ends(source));
            }
        }
    }
    out
}

/// The wallet's own contents played before `object`, near and far.
pub(super) fn beneath(view: &CatalogView, object: &ObjectKey) -> Vec<ObjectKey> {
    leaning(view, &|_| 0)
        .beneath(object)
        .into_iter()
        .filter(|k| view.entries.contains_key(k))
        .collect()
}

impl Session {
    fn traces_file(&self) -> std::path::PathBuf {
        self.state_dir.join("traces.json")
    }

    fn own_traces(&self) -> OwnTraces {
        std::fs::read(self.traces_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Remember how a sealed content is found again, on this device.
    pub(super) fn keep_traces(&self, source: &FileSource, object: &ObjectKey) {
        let Some(left) = self.left_behind(source) else {
            return;
        };
        let mut own = self.own_traces();
        own.0.push((hex::encode(object), left));
        let over = own.0.len().saturating_sub(MOST_TRACED);
        own.0.drain(..over);
        if let Ok(bytes) = serde_json::to_vec(&own) {
            let _ = write_private(&self.traces_file(), &bytes);
        }
    }

    /// The wallet's own contents a sealed one may lean on, each viewed into
    /// a file of `hold`: the one `--version-of` names, or the nearest by the
    /// traces this device keeps.
    pub(super) fn near_own(
        &self,
        source: &FileSource,
        hold: &mut Vec<TempFile>,
    ) -> Result<Vec<AtHand>, String> {
        if self.film.alone {
            return Ok(Vec::new());
        }
        let keys = match self.film.version_of {
            Some(key) => vec![key],
            None => {
                let own = self.own_traces();
                if own.0.is_empty() {
                    return Ok(Vec::new());
                }
                let mut index = TraceIndex::default();
                for (object, left) in own.0 {
                    let (traces, looks) = left.read();
                    index.add(parse_key(&object)?, traces, looks);
                }
                match self.left_behind(source).map(|l| l.read()) {
                    Some((traces, looks)) => index.near(traces, &looks),
                    None => Vec::new(),
                }
            }
        };
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let view = self.load_catalog()?.0.view();
        let edges = leaning(&view, &|_| 0);
        let most = self
            .refs
            .get()
            .copied()
            .unwrap_or_default()
            .chain_max_differences as usize;
        let len_of = |k: &ObjectKey| view.entries.get(k).map_or(0, |e| e.len);
        let mut left = self.refs_budget(source.content_len());
        let mut out: Vec<AtHand> = Vec::new();
        for key in keys {
            if out.len() == MAX_SOURCES {
                break;
            }
            let beneath = edges.beneath(&key);
            let gone = |k: &ObjectKey| self.film.without.contains(k);
            if gone(&key) || beneath.iter().any(gone) || row_of(&view, &key) >= most {
                continue;
            }
            let entry = view.entries.get(&key);
            if entry.is_none() && self.film.version_of.is_none() {
                continue;
            }
            let cold = beneath
                .iter()
                .chain([&key])
                .map(len_of)
                .fold(0u64, u64::saturating_add);
            if cold > left {
                continue;
            }
            let path = self.source_path(&key);
            let guard = TempFile::new(&path);
            let content_key = entry.and_then(|e| self.key_of(e));
            if let Err(e) = self.view_into(&key, content_key.as_ref(), &path) {
                if self.film.version_of.is_some() {
                    return Err(e);
                }
                continue;
            }
            left -= cold;
            let name = name_of(&path)?;
            if out.iter().any(|o| o.name == name) {
                continue;
            }
            hold.push(guard);
            out.push(AtHand { key, path, name });
        }
        Ok(out)
    }

    /// The catalog operation that says what `object` leans on.
    pub(super) fn leans(
        &self,
        object: ObjectKey,
        content: &Path,
        sources: &[ObjectKey],
    ) -> Result<CatalogOp, String> {
        Ok(CatalogOp::Leans {
            object,
            name: name_of(content)?,
            sources: sources.to_vec(),
        })
    }

    /// The epoch `object` ends in: 0 when it is not live.
    fn ends(&self, object: &ObjectKey) -> u64 {
        self.object_of(object)
            .ok()
            .and_then(|a| a.get("expires_at_epoch")?.as_u64())
            .unwrap_or(0)
    }

    /// Wait until every holder of `object` answered for its share.
    fn wait_confirmed(&self, object: &ObjectKey) -> Result<(), String> {
        let deadline = Instant::now() + self.wait;
        loop {
            let answer = self.object_of(object)?;
            if answer.get("custody_confirmed").and_then(Value::as_bool) == Some(true) {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "{} is not confirmed by its holders yet; run this again later",
                    hex::encode(object)
                ));
            }
            std::thread::sleep(super::POLL);
        }
    }
}

/// Write the sealed `object` of the wallet again as `how` asks, under the
/// same key: what it stands on changes, who can open it does not. The chain
/// keeps the old one for the probation. Returns the object that stands.
pub(super) fn rewrite(
    s: &mut Session,
    object: &ObjectKey,
    how: FilmHow,
) -> Result<ObjectKey, String> {
    let (mut cat, head) = s.load_catalog()?;
    let entry = cat
        .view()
        .entries
        .get(object)
        .cloned()
        .ok_or("the wallet catalog does not list this object")?;
    if entry.visibility != EntryVisibility::Sealed {
        return Err("the network writes public objects again by itself".into());
    }
    let answer = s.object_of(object)?;
    let number = |f: &str| answer.get(f).and_then(Value::as_u64);
    let ends = number("expires_at_epoch").ok_or("the object is not live")?;
    let before = answer
        .get("record")
        .and_then(|r| r.get("object_len")?.as_u64())
        .unwrap_or(0);
    let plain = s
        .state_dir
        .join(format!("view-{}.part", hex::encode(object)));
    let _plain_guard = TempFile::new(&plain);
    let key = s.key_of(&entry);
    let len = s.view_into(object, key.as_ref(), &plain)?;
    let source =
        FileSource::open(&plain).map_err(|e| format!("cannot read {}: {e}", plain.display()))?;
    let now = s.plan(1, Lifetime::Epochs(1))?;
    let lifetime = ends.saturating_sub(now.epoch).max(1);
    let plan = s.plan(len, Lifetime::Epochs(lifetime.max(now.min_lifetime_epochs)))?;
    let was = std::mem::replace(&mut s.film, how);
    let coded = s.code_best(&source, Some((entry.device, entry.index)), plan.space);
    s.film = was;
    let (stream, film) = coded?;
    let (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
    let new = record.commitment;
    if new == *object {
        return Ok(new);
    }
    let sources = film.as_ref().map(|f| f.sources.clone()).unwrap_or_default();
    println!(
        "`{}`: {before} bytes, {} bytes written again over {} contents",
        entry.name,
        record.object_len,
        sources.len()
    );
    let held = s.object_of(&new)?;
    if held.get("status").and_then(Value::as_str) != Some("live") {
        let (tx, fee) = s.registration(
            &stream,
            (&record, &roots),
            film.as_ref(),
            plan.lifetime_epochs,
        )?;
        super::composite_put::covers(fee, s.spendable()?)?;
        let hash = s.send_bud(tx)?;
        s.wait_included(&[hash])?;
    }
    s.deliver_stream(&stream, &record.commitment, &new, &roots)?;
    s.wait_confirmed(&new)?;
    let mut pending = Vec::new();
    if let Some(id) = entry.nft {
        let hash = s.send_bud(BudTx::MoveNft {
            nft: derive_bud_nft_id(id),
            object: new,
            sealed_meta: Some(s.root.nft_meta_commitment(&new, &entry.name)),
        })?;
        s.wait_included(&[hash])?;
    }
    pending.push(s.send_bud(BudTx::ReencodeSealed { old: *object, new })?);
    s.wait_included(&pending)?;
    let moved = CatalogEntry {
        object: new,
        ..entry
    };
    let ops = [
        CatalogOp::Move {
            from: *object,
            to: moved,
        },
        s.leans(new, &plain, &sources)?,
    ];
    for op in ops {
        cat.append(s.device, op).map_err(|e| e.to_string())?;
    }
    let mut pending = Vec::new();
    let prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    s.finish_catalog(&prepared, head)?;
    s.keep_traces(&source, &new);
    Ok(new)
}

/// Before `object` goes, write what leans on it again without it. The sizes
/// are printed before anything is deleted.
pub(super) fn free_dependents(s: &mut Session, object: &ObjectKey) -> Result<(), String> {
    let view = s.load_catalog()?.0.view();
    for dependent in leaning(&view, &|_| 0).before_it_goes(object) {
        rewrite(
            s,
            &dependent,
            FilmHow {
                without: vec![*object],
                ..FilmHow::default()
            },
        )?;
    }
    Ok(())
}

/// Make sure the object `target` names opens with nothing but itself, for
/// somebody else is to open it. Returns its commitment.
pub(super) fn whole(s: &mut Session, target: &str) -> Result<String, String> {
    let view = s.load_catalog()?.0.view();
    let object = super::resolve(&view, target)?.object;
    if leaning(&view, &|_| 0).is_whole(&object) {
        return Ok(hex::encode(object));
    }
    let how = FilmHow {
        alone: true,
        ..FilmHow::default()
    };
    rewrite(s, &object, how).map(hex::encode)
}

/// Take the last rewriting of a sealed object back: the old object `old`
/// stands again.
pub(super) fn rollback(s: &mut Session, old: &str) -> Result<(), String> {
    let old = parse_key(old)?;
    let answer = s.object_of(&old)?;
    let new = answer
        .get("sealed_reencoding")
        .and_then(|r| r.get("new")?.as_str())
        .ok_or("this object was not written again, or its probation is over")
        .and_then(|h| parse_key(h).map_err(|_| "the node answered no object"))?;
    let (mut cat, head) = s.load_catalog()?;
    let entry = cat
        .view()
        .entries
        .get(&new)
        .cloned()
        .ok_or("the wallet catalog does not list the object that stands")?;
    if let Some(id) = entry.nft {
        let hash = s.send_bud(BudTx::MoveNft {
            nft: derive_bud_nft_id(id),
            object: old,
            sealed_meta: Some(s.root.nft_meta_commitment(&old, &entry.name)),
        })?;
        s.wait_included(&[hash])?;
    }
    // The old video opens only while what it leaned on is still here.
    let leaned = cat
        .leaned(&old)
        .map_err(|e| format!("{}: {e}", hex::encode(old)))?;
    let hash = s.send_bud(BudTx::RollbackReencode { old })?;
    s.wait_included(&[hash])?;
    let back = CatalogEntry {
        object: old,
        ..entry
    };
    let mut ops = vec![CatalogOp::Move {
        from: new,
        to: back,
    }];
    if let Some((name, sources)) = leaned {
        ops.push(CatalogOp::Leans {
            object: old,
            name,
            sources,
        });
    }
    for op in ops {
        cat.append(s.device, op).map_err(|e| e.to_string())?;
    }
    let mut pending = Vec::new();
    let prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    s.finish_catalog(&prepared, head)?;
    println!("{} stands again", hex::encode(old));
    Ok(())
}

/// `bud storage keep`: what a wallet owes its sources, once a month.
pub(super) fn keep(s: &mut Session, force: bool) -> Result<(), String> {
    let plan = s.plan(1, Lifetime::Epochs(1))?;
    let view = s.load_catalog()?.0.view();
    let mut ends: BTreeMap<ObjectKey, u64> = BTreeMap::new();
    for (object, (_, sources)) in &view.leaning {
        for key in sources.iter().chain([object]) {
            if !ends.contains_key(key) {
                ends.insert(*key, s.ends(key));
            }
        }
    }
    let edges = leaning(&view, &|k| ends.get(k).copied().unwrap_or(0));

    // A source lives as long as the longest-lived of what leans on it.
    let mut until: BTreeMap<ObjectKey, u64> = BTreeMap::new();
    for object in view.leaning.keys() {
        let end = ends.get(object).copied().unwrap_or(0);
        for source in edges.renewed_with(object, end) {
            let e = until.entry(source).or_default();
            *e = (*e).max(end);
        }
    }
    for (source, end) in &until {
        let most = end.saturating_sub(plan.epoch);
        super::composite_put::renew_to(s, source, *end, most, 0)?;
        println!("renewed the source {} to epoch {end}", hex::encode(source));
    }

    // A public source about to end moves into the wallet.
    let within = COPY_DAYS.saturating_mul(plan.epochs_per_day);
    for source in edges.to_copy(plan.epoch, within) {
        copy_source(s, &source)?;
    }

    // The holders of every source are asked for one symbol of each share.
    let view = s.load_catalog()?.0.view();
    let looked_file = s.state_dir.join("looked.json");
    let mut looked: BTreeMap<String, u64> = std::fs::read(&looked_file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let now = unix_now();
    let mut sources: Vec<ObjectKey> = view
        .leaning
        .values()
        .flat_map(|(_, sources)| sources.iter().copied())
        .filter(|k| view.entries.contains_key(k))
        .collect();
    sources.extend(super::collection::volumes_leaned_on(s)?);
    sources.sort_unstable();
    sources.dedup();
    for source in sources {
        let name = hex::encode(source);
        let last = looked.get(&name).copied().unwrap_or(0);
        if !force && now.saturating_sub(last) < LOOK_DAYS * 86_400 {
            continue;
        }
        let again = look_after(s, &source)?;
        println!("source {name}: {again} shares uploaded again");
        looked.insert(name, now);
        let bytes = serde_json::to_vec(&looked).map_err(|e| e.to_string())?;
        write_private(&looked_file, &bytes)?;
    }
    Ok(())
}

/// Copy the public object `source` into the wallet, sealed, and let what
/// leans on it lean on the copy: both are the same content by name.
fn copy_source(s: &mut Session, source: &ObjectKey) -> Result<(), String> {
    let plain = s
        .state_dir
        .join(format!("view-{}.part", hex::encode(source)));
    let _guard = TempFile::new(&plain);
    let len = s.view_into(source, None, &plain)?;
    let file =
        FileSource::open(&plain).map_err(|e| format!("cannot read {}: {e}", plain.display()))?;
    let (mut cat, head) = s.load_catalog()?;
    let view = cat.view();
    let dependents: Vec<_> = view
        .leaning
        .iter()
        .filter(|(_, (_, sources))| sources.contains(source))
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    let end = dependents.iter().map(|(k, _)| s.ends(k)).max().unwrap_or(0);
    let epoch = s.plan(1, Lifetime::Epochs(1))?.epoch;
    let plan = s.plan(len, Lifetime::Epochs(end.saturating_sub(epoch).max(1)))?;
    let index = cat.next_index(s.device);
    let stream = code(
        s,
        &file,
        EntryVisibility::Sealed,
        (s.device, index),
        plan.space,
    )?;
    let (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
    let object = record.commitment;
    let (tx, fee) = s.registration(&stream, (&record, &roots), None, plan.lifetime_epochs)?;
    super::composite_put::covers(fee, s.spendable()?)?;
    let hash = s.send_bud(tx)?;
    s.wait_included(&[hash])?;
    cat.append(
        s.device,
        CatalogOp::Add(CatalogEntry {
            device: s.device,
            index,
            object,
            name: format!("source-{}", hex::encode(source.get(..8).unwrap_or(source))),
            kind: "application/octet-stream".to_owned(),
            visibility: EntryVisibility::Sealed,
            len,
            nft: None,
        }),
    )
    .map_err(|e| e.to_string())?;
    for (dependent, (name, mut sources)) in dependents {
        for k in &mut sources {
            if k == source {
                *k = object;
            }
        }
        cat.append(
            s.device,
            CatalogOp::Leans {
                object: dependent,
                name,
                sources,
            },
        )
        .map_err(|e| e.to_string())?;
    }
    let mut pending = Vec::new();
    let prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    s.deliver_stream(&stream, &record.commitment, &object, &roots)?;
    s.finish_catalog(&prepared, head)?;
    println!(
        "the public source {} ends soon: copied as {}",
        hex::encode(source),
        hex::encode(object)
    );
    Ok(())
}

/// Ask every holder of `object` for a symbol of its share and hand the
/// share out again to those that do not have it. How many were.
fn look_after(s: &Session, object: &ObjectKey) -> Result<usize, String> {
    let (record, seg) = s.record_of(object)?;
    let plan = SpacePlan::from(&record);
    let text = |e: PipelineError| format!("{e:?}");
    let mut again = 0;
    for segment in 0..seg.count() {
        let placement = s.call(
            "bud_storageGetPlacement",
            json!({ "object": hex::encode(object), "segment": segment }),
        )?;
        let shares = client::shares_from_answer(segment, &placement);
        let mut seed = [0u8; 32];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut seed);
        let lost = unanswered((object, &record), segment, &shares, &seed, &mut |request| {
            s.call("bud_storageGetSymbols", request.clone()).ok()
        });
        if lost.is_empty() {
            continue;
        }
        let mut roots = Vec::new();
        let bytes = fetch_verified_segment(&record, &seg, segment, &mut |i| {
            let fetch = s.fetch_segment(object, &seg, i).map_err(|e| {
                PipelineError::Fountain(budlum_core::bud::fountain::FountainError::Io(e))
            })?;
            roots.clone_from(&fetch.roots);
            Ok(fetch)
        })
        .map_err(text)?;
        let enc =
            SegmentEncoder::new(segment, &bytes, &record.profile).map_err(|e| format!("{e:?}"))?;
        let (symbols, root) = code_committed(&enc, &plan).map_err(text)?;
        let path = roots
            .iter()
            .find(|(r, _)| *r == root)
            .map(|(_, path)| path.clone())
            .or_else(|| (seg.count() == 1).then(Vec::new))
            .ok_or("no holder names the segment's root")?;
        let cutter = Cutter::new(&symbols, &path, None);
        for share in &lost {
            for batch in cutter.cut(share).map_err(|e| e.to_string())? {
                s.call(
                    "bud_storagePutSymbols",
                    json!({
                        "holder": hex::encode(share.holder),
                        "object": hex::encode(object),
                        "segment": segment,
                        "items": batch,
                    }),
                )?;
            }
            again += 1;
        }
    }
    Ok(again)
}
