//! `bud bns publish-site`: a static site as public objects and a manifest.
//!
//! Every file of the site is its own public object, coded and delivered
//! through the same streaming path as `bud storage put --public`. A
//! [`SiteManifest`] maps each route to the file's reference; it is a public
//! object too, and `BnsSetContent` points the name at it. The gateway reads
//! the name's proof, then the manifest, then the route's object, and checks
//! each body against the content id the manifest names.
//!
//! The name moves only after every object of the new site is registered
//! and every holder of every segment has its share: a name never points at
//! a manifest whose files are not held yet. A file already live under this
//! wallet with confirmed custody is not uploaded again, and every object the
//! site stands on is brought to the same end, so no file of a live site
//! lapses before its manifest. `--prune` deletes the objects the previous
//! manifest named and the new one does not.

use super::composite_put;
use super::{
    check_lifetime, code, json, rpc_call, unix_now, Lifetime, ObjectKey, ObjectRecord, Session,
    TempFile, TransactionType, Value,
};
use budlum_core::bud::content_ref::ContentRef;
use budlum_core::bud::fees::fee_bound;
use budlum_core::bud::pipeline::SpacePlan;
use budlum_core::bud::stream::{FileSource, Reopen};
use budlum_core::bud::tx::BudTx;
use budlum_core::bud::wallet_data::EntryVisibility;
use budlum_core::web_gateway::manifest::{Route, SiteManifest, MAX_MANIFEST_ROUTES};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The route a site directory's entry page answers at.
const INDEX_ROUTE: &str = "/index.html";

/// One file of a site, as the walker found it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SiteFile {
    /// The request path, with its leading slash.
    pub(super) route: String,
    /// The type the gateway serves it with.
    pub(super) mime: &'static str,
    /// Where the bytes are on this machine.
    pub(super) path: PathBuf,
}

/// The type a site file is served with, from its extension: only the types
/// the gateway's manifest admits, so a publish never builds a manifest the
/// gateway refuses to serve.
fn mime_of(path: &Path) -> Result<&'static str, String> {
    let ext = path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .map(str::to_ascii_lowercase);
    Ok(match ext.as_deref() {
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("txt" | "md") => "text/plain",
        Some("js" | "mjs") => "application/javascript",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        Some("mp4" | "m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("ogg" | "opus") => "audio/ogg",
        _ => {
            return Err(format!(
                "{} has a type the gateway does not serve (html, css, txt, js, json, png, \
                 jpeg, webp, svg, woff2, mp4, webm, mp3, m4a, ogg)",
                path.display()
            ))
        }
    })
}

/// The files of a site: a directory with an `index.html`, or one file,
/// which is then the site's index. Routes are sorted; symbolic links are
/// refused, so a site cannot publish a file outside its directory.
fn walk(root: &Path) -> Result<(String, Vec<SiteFile>), String> {
    let meta = std::fs::symlink_metadata(root)
        .map_err(|e| format!("cannot stat {}: {e}", root.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing a symbolic link: {}", root.display()));
    }
    if meta.is_file() {
        let name = root
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .ok_or("the file name is not UTF-8")?;
        let route = format!("/{name}");
        let file = SiteFile {
            route: route.clone(),
            mime: mime_of(root)?,
            path: root.to_path_buf(),
        };
        return Ok((route, vec![file]));
    }
    if !meta.is_dir() {
        return Err(format!(
            "{} is neither a file nor a directory",
            root.display()
        ));
    }
    let mut files = BTreeMap::new();
    walk_dir(root, root, &mut files)?;
    if !files.contains_key(INDEX_ROUTE) {
        return Err("a site directory needs an `index.html`".into());
    }
    Ok((INDEX_ROUTE.to_owned(), files.into_values().collect()))
}

fn walk_dir(root: &Path, dir: &Path, out: &mut BTreeMap<String, SiteFile>) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if kind.is_symlink() {
            return Err(format!("refusing a symbolic link: {}", path.display()));
        }
        if kind.is_dir() {
            walk_dir(root, &path, out)?;
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
        let mut route = String::new();
        for part in rel.components() {
            let part = part
                .as_os_str()
                .to_str()
                .ok_or_else(|| format!("{} is not a UTF-8 path", path.display()))?;
            route.push('/');
            route.push_str(part);
        }
        if out.len() >= MAX_MANIFEST_ROUTES {
            return Err(format!("a site holds at most {MAX_MANIFEST_ROUTES} files"));
        }
        let mime = mime_of(&path)?;
        out.insert(route.clone(), SiteFile { route, mime, path });
    }
    Ok(())
}

/// What the chain holds of an object a site names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Held {
    /// Not live, or another wallet's registration whose custody nobody
    /// confirmed: it is registered and delivered.
    Absent,
    /// Live under this wallet. Unconfirmed custody is delivered again.
    Own { confirmed: bool },
    /// Live under another wallet: the site reads it, and does not stand on it.
    Other,
}

/// What a name holds before the publish.
#[derive(Debug, Clone, Default)]
struct NameState {
    /// The reference the name points at.
    pub(super) content: Option<ContentRef>,
    /// That reference read as a site manifest, when it is one.
    pub(super) manifest: Option<SiteManifest>,
    /// Why the name's content could not be read, when it is live and may be a
    /// manifest: what it names is then unknown.
    pub(super) unread: Option<String>,
}

/// The chain and the network, as a publish uses them.
trait SiteBackend {
    /// The longest object the chain admits in one piece.
    fn max_object_bytes(&mut self) -> Result<u64, String>;
    /// The length of the file at `path`.
    fn file_len(&mut self, path: &Path) -> Result<u64, String>;
    /// Code the file at `path` as a public object and answer its reference.
    fn content_of(&mut self, path: &Path) -> Result<ContentRef, String>;
    /// Store the file at `path`, longer than one object, as parts under a
    /// map: registered and delivered when this returns.
    fn publish_long(&mut self, path: &Path) -> Result<ContentRef, String>;
    /// Whether the object is live, and whose.
    fn held(&mut self, content: &ContentRef) -> Result<Held, String>;
    /// Register every coded file of `paths` and wait for their blocks.
    fn register(&mut self, paths: &[&Path]) -> Result<(), String>;
    /// Hand every holder of every segment of the file's object its share.
    fn deliver(&mut self, path: &Path) -> Result<(), String>;
    /// Bring every object of `objects` to the same end as the newest.
    fn align(&mut self, objects: &[ObjectKey]) -> Result<(), String>;
    /// What `name` points at now. Refuses a name this wallet does not own.
    fn name_state(&mut self, name: &str) -> Result<NameState, String>;
    /// Every object the wallet's drive or another of its names stands on.
    fn used_elsewhere(&mut self, name: &str) -> Result<BTreeSet<ObjectKey>, String>;
    /// Point `name` at `manifest` and wait for the block.
    fn bind(&mut self, name: &str, manifest: &ContentRef) -> Result<(), String>;
    /// Delete an object this wallet owns.
    fn delete(&mut self, object: &ObjectKey) -> Result<(), String>;
}

/// What a publish did.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Published {
    /// The manifest the name now points at.
    pub(super) manifest: ContentRef,
    /// The routes whose objects were registered by this publish.
    pub(super) uploaded: Vec<String>,
    /// The routes whose objects were already live under this wallet.
    pub(super) kept: Vec<String>,
    /// The objects deleted by `--prune`.
    pub(super) pruned: Vec<ObjectKey>,
}

/// Publish `files` as `name`'s site, its manifest written to `manifest_path`.
///
/// # Errors
///
/// A bad name, a file of a type the gateway does not serve, a manifest
/// the gateway would refuse, or any refusal of the chain or a holder. The
/// name is not moved unless every object was registered and delivered.
fn publish<B: SiteBackend>(
    b: &mut B,
    name: &str,
    index: &str,
    files: &[SiteFile],
    csp: Option<String>,
    prune: bool,
    manifest_path: &Path,
) -> Result<Published, String> {
    if !budlum_core::bns::BnsRegistry::is_valid_name(name) {
        return Err(format!("`{name}` is not a <label>.bud name"));
    }
    let before = b.name_state(name)?;
    // What else the wallet stands on is read before anything is paid for:
    // equal files are one object, whatever names or drive entries hold them.
    let elsewhere = if prune {
        if let Some(why) = &before.unread {
            return Err(format!(
                "what {name} names now cannot be read, so nothing can be pruned: {why}"
            ));
        }
        b.used_elsewhere(name)?
    } else {
        BTreeSet::new()
    };
    let max = b.max_object_bytes()?;
    let mut routes = BTreeMap::new();
    let mut by_route = BTreeMap::new();
    let mut long = Vec::new();
    for file in files {
        let len = b.file_len(&file.path)?;
        if len == 0 {
            return Err(format!("{} is empty", file.path.display()));
        }
        // A file longer than one object is parts under a map. The map's
        // name is known once its parts are registered, so a stand-in holds
        // its route until the rest of the site is checked.
        let content = if len > max {
            long.push(file);
            stand_in(len)?
        } else {
            b.content_of(&file.path)?
        };
        routes.insert(
            file.route.clone(),
            Route {
                content,
                mime: file.mime.to_owned(),
            },
        );
        by_route.insert(file.route.clone(), (file.path.clone(), content));
    }
    let mut manifest = SiteManifest {
        index: index.to_owned(),
        routes,
        csp,
    };
    let bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
    // The manifest the gateway would read back, checked before anything is
    // paid for.
    SiteManifest::from_json_bytes(&bytes)?;
    manifest
        .resolve("/")
        .map_err(|e| format!("the manifest does not serve its index: {e:?}"))?;
    let mut own = Vec::new();
    let mut uploaded = Vec::new();
    let mut kept = Vec::new();
    for file in long {
        by_route.remove(&file.route);
        let content = b.publish_long(&file.path)?;
        own.push(content.object_commitment);
        let had = before.manifest.as_ref().is_some_and(|m| {
            m.routes
                .values()
                .any(|r| r.content.object_commitment == content.object_commitment)
        });
        if had {
            kept.push(file.route.clone());
        } else {
            uploaded.push(file.route.clone());
        }
        if let Some(route) = manifest.routes.get_mut(&file.route) {
            route.content = content;
        }
    }
    let bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
    std::fs::write(manifest_path, &bytes)
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let manifest_ref = b.content_of(manifest_path)?;

    // Each object once, whatever number of routes name it.
    let mut objects: BTreeMap<ObjectKey, (PathBuf, ContentRef, Vec<String>)> = BTreeMap::new();
    for (route, (path, content)) in &by_route {
        objects
            .entry(content.object_commitment)
            .or_insert_with(|| (path.clone(), *content, Vec::new()))
            .2
            .push(route.clone());
    }
    objects
        .entry(manifest_ref.object_commitment)
        .or_insert_with(|| (manifest_path.to_path_buf(), manifest_ref, Vec::new()));

    let mut register = Vec::new();
    let mut deliver = Vec::new();
    for (object, (path, content, named_by)) in &objects {
        match b.held(content)? {
            Held::Absent => {
                register.push(path.as_path());
                deliver.push(path.as_path());
                own.push(*object);
                uploaded.extend(named_by.iter().cloned());
            }
            Held::Own { confirmed } => {
                if !confirmed {
                    deliver.push(path.as_path());
                }
                own.push(*object);
                kept.extend(named_by.iter().cloned());
            }
            Held::Other => {
                eprintln!(
                    "note: {} is held by another wallet; the site reads it and does not \
                     stand on it",
                    named_by.join(", ")
                );
                kept.extend(named_by.iter().cloned());
            }
        }
    }
    b.register(&register)?;
    // The manifest names each file by the key it was laid out with. Another
    // account that registered a file first keeps that key, and may delete
    // what stands there: the site is then laid out again.
    for (path, content, _) in objects.values() {
        if register.contains(&path.as_path()) && !matches!(b.held(content)?, Held::Own { .. }) {
            return Err(format!(
                "another account registered {} at the same time; run the same command again",
                path.display()
            ));
        }
    }
    for path in &deliver {
        b.deliver(path)?;
    }
    b.align(&own)?;
    if before.content != Some(manifest_ref) {
        b.bind(name, &manifest_ref)?;
    }

    let mut pruned = Vec::new();
    if prune {
        let mut old = BTreeSet::new();
        if let Some(prev) = before.content {
            old.insert(prev.object_commitment);
        }
        if let Some(prev) = &before.manifest {
            old.extend(prev.routes.values().map(|r| r.content.object_commitment));
        }
        for object in old {
            if objects.contains_key(&object) || elsewhere.contains(&object) || own.contains(&object)
            {
                continue;
            }
            let content = before
                .manifest
                .as_ref()
                .and_then(|m| {
                    m.routes
                        .values()
                        .find(|r| r.content.object_commitment == object)
                })
                .map(|r| r.content)
                .or(before.content.filter(|c| c.object_commitment == object));
            // Only what this wallet owns is deleted.
            let mine = match content {
                Some(c) => matches!(b.held(&c)?, Held::Own { .. }),
                None => false,
            };
            if mine {
                b.delete(&object)?;
                pruned.push(object);
            }
        }
    }
    Ok(Published {
        manifest: manifest_ref,
        uploaded,
        kept,
        pruned,
    })
}

/// What a route names while its file waits to be stored.
fn stand_in(len: u64) -> Result<ContentRef, String> {
    let id = budlum_core::bud::content_id::ContentId {
        kind: budlum_core::bud::content_id::ContentIdKind::Public,
        digest: [1; 32],
        len,
    };
    ContentRef::new(id, [1; 32], None).map_err(|e| format!("{e:?}"))
}

/// The objects a site's manifest stands on, the manifest first.
fn site_objects(manifest_ref: &ContentRef, manifest: &SiteManifest) -> Vec<ObjectKey> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for object in std::iter::once(manifest_ref.object_commitment).chain(
        manifest
            .routes
            .values()
            .map(|r| r.content.object_commitment),
    ) {
        if seen.insert(object) {
            out.push(object);
        }
    }
    out
}

/// What a `bud_bnsResolveFull` answer points at: its subdomains' contents, and
/// the name's own when `whole`.
fn contents_of(full: &Value, whole: bool) -> Result<Vec<ContentRef>, String> {
    let subdomains = full
        .get("subdomains")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|subs| subs.values());
    subdomains
        .chain(whole.then_some(full))
        .filter_map(|row| row.get("content"))
        .filter(|content| !content.is_null())
        .map(budlum_core::bns::types::content_ref_from_json)
        .collect()
}

/// A publish run against the node: the wallet session and the lifetime it
/// pays for.
struct SessionSite<'a> {
    s: &'a mut Session,
    lifetime: Lifetime,
    coded: BTreeMap<PathBuf, (ObjectRecord, Vec<[u8; 32]>)>,
}

impl<'a> SessionSite<'a> {
    pub(super) fn new(s: &'a mut Session, lifetime: Lifetime) -> Self {
        Self {
            s,
            lifetime,
            coded: BTreeMap::new(),
        }
    }

    fn coded(&self, path: &Path) -> Result<&(ObjectRecord, Vec<[u8; 32]>), String> {
        self.coded
            .get(path)
            .ok_or_else(|| format!("{} was not coded", path.display()))
    }

    /// The manifest at `content`: `None` for one that is not live or is no
    /// manifest.
    fn manifest_at(&self, content: &ContentRef) -> Result<Option<SiteManifest>, String> {
        let short =
            content.content_id.len <= budlum_core::web_gateway::manifest::MAX_MANIFEST_BYTES as u64;
        if content.content_id.kind != budlum_core::bud::content_id::ContentIdKind::Public || !short
        {
            return Ok(None);
        }
        if self.expiry(&content.object_commitment)?.is_none() {
            return Ok(None);
        }
        let bytes = self.s.open_with(&content.object_commitment, None)?;
        Ok(SiteManifest::from_json_bytes(&bytes).ok())
    }

    fn expiry(&self, object: &ObjectKey) -> Result<Option<u64>, String> {
        let answer = self.s.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(object) }),
        )?;
        Ok(answer.get("expires_at_epoch").and_then(Value::as_u64))
    }
}

impl SiteBackend for SessionSite<'_> {
    fn max_object_bytes(&mut self) -> Result<u64, String> {
        Ok(self.s.limits()?.max_object_bytes)
    }

    fn file_len(&mut self, path: &Path) -> Result<u64, String> {
        Ok(std::fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len())
    }

    fn content_of(&mut self, path: &Path) -> Result<ContentRef, String> {
        let source =
            FileSource::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let plan = self.s.plan(source.content_len(), self.lifetime)?;
        let stream = code(self.s, &source, EntryVisibility::Public, (0, 0), plan.space)?;
        let (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
        let object = self.s.settled_key(&record.commitment)?;
        let content = ContentRef::new(record.content_id, object, None)
            .map_err(|e| format!("{}: {e:?}", path.display()))?;
        self.coded.insert(path.to_path_buf(), (record, roots));
        Ok(content)
    }

    fn publish_long(&mut self, path: &Path) -> Result<ContentRef, String> {
        let (id, map) = composite_put::publish_composite(self.s, path, self.lifetime)?;
        ContentRef::new(id, map, None).map_err(|e| format!("{}: {e:?}", path.display()))
    }

    fn held(&mut self, content: &ContentRef) -> Result<Held, String> {
        let answer = self.s.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(content.object_commitment) }),
        )?;
        if answer.get("status").and_then(Value::as_str) != Some("live") {
            return Ok(Held::Absent);
        }
        let owner = answer.get("owner").and_then(Value::as_str);
        if owner != Some(self.s.address_hex().as_str()) {
            // An unconfirmed registration of another wallet keeps nothing
            // yet: this wallet registers its own beside it.
            let kept = answer.get("custody_confirmed").and_then(Value::as_bool) == Some(true);
            return Ok(if kept { Held::Other } else { Held::Absent });
        }
        Ok(Held::Own {
            confirmed: answer
                .get("custody_confirmed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }

    fn register(&mut self, paths: &[&Path]) -> Result<(), String> {
        let mut txs = Vec::new();
        let mut total: u64 = 0;
        for path in paths {
            let (record, _) = self.coded(path)?.clone();
            let plan = self.s.plan(record.object_len, self.lifetime)?;
            check_lifetime(&plan)?;
            if !plan.registrable {
                return Err(format!(
                    "the network holds {} Full custodians of the {} a registration needs",
                    plan.full_holders, plan.needed_holders
                ));
            }
            total = total.saturating_add(plan.fee_atoms);
            txs.push(BudTx::RegisterObject {
                record,
                lifetime_epochs: plan.lifetime_epochs,
                gateway: None,
                max_fee: Some(fee_bound(plan.fee_atoms)),
                ticket: None,
            });
        }
        if txs.is_empty() {
            return Ok(());
        }
        println!("registering {} objects, fee {total} atoms", txs.len());
        composite_put::covers(total, self.s.spendable()?)?;
        let mut hashes = Vec::new();
        for tx in txs {
            hashes.push(self.s.send_bud(tx)?);
        }
        self.s.wait_included(&hashes)
    }

    fn deliver(&mut self, path: &Path) -> Result<(), String> {
        let (record, roots) = self.coded(path)?.clone();
        let source =
            FileSource::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let stream = code(
            self.s,
            &source,
            EntryVisibility::Public,
            (0, 0),
            SpacePlan::from(&record),
        )?;
        let object = self.s.settled_key(&record.commitment)?;
        self.s
            .deliver_stream(&stream, &record.commitment, &object, &roots)
    }

    fn align(&mut self, objects: &[ObjectKey]) -> Result<(), String> {
        let mut ends = Vec::new();
        for object in objects {
            ends.push((*object, self.expiry(object)?));
        }
        let Some(end) = ends.iter().filter_map(|(_, e)| *e).max() else {
            return Ok(());
        };
        for (object, expires) in ends {
            if let Some(short) = expires.and_then(|e| end.checked_sub(e)).filter(|n| *n > 0) {
                composite_put::renew_to(self.s, &object, end, short, 0)?;
            }
        }
        Ok(())
    }

    fn name_state(&mut self, name: &str) -> Result<NameState, String> {
        let full = rpc_call(&self.s.rpc, "bud_bnsResolveFull", json!([name]))?;
        if full.is_null() {
            return Err(format!("{name} is not registered; register it first"));
        }
        let owner = full
            .get("owner")
            .and_then(Value::as_str)
            .map(|o| o.trim_start_matches("0x").to_ascii_lowercase());
        if owner.as_deref() != Some(self.s.address_hex().as_str()) {
            return Err(format!("{name} is not owned by this wallet"));
        }
        if full.get("is_expired").and_then(Value::as_bool) == Some(true) {
            return Err(format!("{name} has expired; renew it first"));
        }
        let content = match full.get("content") {
            Some(v) if !v.is_null() => Some(
                budlum_core::bns::types::content_ref_from_json(v)
                    .map_err(|e| format!("{name}: {e}"))?,
            ),
            _ => None,
        };
        let (manifest, unread) = match content.map(|c| self.manifest_at(&c)) {
            Some(Ok(manifest)) => (manifest, None),
            Some(Err(why)) => (None, Some(why)),
            None => (None, None),
        };
        Ok(NameState {
            content,
            manifest,
            unread,
        })
    }

    fn used_elsewhere(&mut self, name: &str) -> Result<BTreeSet<ObjectKey>, String> {
        let (cat, _) = self.s.load_catalog()?;
        let mut used: BTreeSet<ObjectKey> = cat.view().entries.into_keys().collect();
        let me = self.s.address_hex();
        let answer = rpc_call(&self.s.rpc, "bud_bnsListNamesByOwner", json!([me]))?;
        let names = answer
            .get("names")
            .and_then(Value::as_array)
            .ok_or("bud_bnsListNamesByOwner answered no names")?;
        for row in names {
            let other = row
                .get("name")
                .and_then(Value::as_str)
                .ok_or("bud_bnsListNamesByOwner answered a row without a name")?;
            let full = rpc_call(&self.s.rpc, "bud_bnsResolveFull", json!([other]))?;
            for content in contents_of(&full, other != name)? {
                used.insert(content.object_commitment);
                let manifest = self.manifest_at(&content).map_err(|why| {
                    format!("what {other} names cannot be read, so nothing can be pruned: {why}")
                })?;
                if let Some(manifest) = manifest {
                    used.extend(
                        manifest
                            .routes
                            .values()
                            .map(|r| r.content.object_commitment),
                    );
                }
            }
        }
        Ok(used)
    }

    fn bind(&mut self, name: &str, manifest: &ContentRef) -> Result<(), String> {
        let data =
            bincode::serialize(&(name.to_owned(), Some(*manifest))).map_err(|e| e.to_string())?;
        let hash = self.s.send(TransactionType::BnsSetContent, data)?;
        self.s.wait_included(&[hash])
    }

    fn delete(&mut self, object: &ObjectKey) -> Result<(), String> {
        let hash = self.s.send_bud(BudTx::DeleteObject { object: *object })?;
        self.s.wait_included(&[hash])
    }
}

/// `bud bns publish-site`.
pub(super) fn run_publish(
    s: &mut Session,
    name: &str,
    root: &Path,
    lifetime: Lifetime,
    csp: Option<String>,
    prune: bool,
) -> Result<(), String> {
    let (index, files) = walk(root)?;
    std::fs::create_dir_all(&s.state_dir).map_err(|e| format!("{}: {e}", s.state_dir.display()))?;
    let manifest_path = s
        .state_dir
        .join(format!("site-{}-{}.json", name, std::process::id()));
    let _cleanup = TempFile::new(&manifest_path);
    let mut site = SessionSite::new(s, lifetime);
    let done = publish(&mut site, name, &index, &files, csp, prune, &manifest_path)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "name": name,
            "manifest": budlum_core::bns::types::content_ref_to_json(&done.manifest),
            "uploaded": done.uploaded,
            "kept": done.kept,
            "pruned": done.pruned.iter().map(hex::encode).collect::<Vec<_>>(),
            "url": format!("https://{}.{}/", name.trim_end_matches(".bud"),
                budlum_core::web_gateway::host::DEFAULT_GATEWAY_SUFFIX),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

/// The manifest `name` points at, read through the node and checked
/// against the content id the name's record holds.
fn served_manifest(rpc: &str, name: &str) -> Result<(ContentRef, SiteManifest), String> {
    let answer = rpc_call(rpc, "bud_bnsResolveContent", json!([name]))?;
    if answer.is_null() {
        return Err(format!("{name} points at no content"));
    }
    let content = budlum_core::bns::types::content_ref_from_json(
        answer.get("content").ok_or("the answer has no content")?,
    )
    .map_err(|e| format!("{name}: {e}"))?;
    let raw = answer.get("bytes").and_then(Value::as_str).ok_or_else(|| {
        format!(
            "the node cannot read the manifest: {}",
            answer
                .get("view_error")
                .and_then(Value::as_str)
                .unwrap_or("no reason given")
        )
    })?;
    let bytes =
        hex::decode(raw.trim_start_matches("0x")).map_err(|e| format!("manifest bytes: {e}"))?;
    if !content.content_id.matches_public(&bytes) {
        return Err("the manifest bytes do not match the name's content id".into());
    }
    Ok((content, SiteManifest::from_json_bytes(&bytes)?))
}

/// `bud bns renew-site`: every object of the site to the same new end.
pub(super) fn run_renew(s: &mut Session, name: &str, lifetime: Lifetime) -> Result<(), String> {
    let (content, manifest) = served_manifest(&s.rpc, name)?;
    let objects = site_objects(&content, &manifest);
    let extra = s.plan(1, lifetime)?.lifetime_epochs;
    let mut latest = 0u64;
    let mut ends = Vec::with_capacity(objects.len());
    for object in &objects {
        let answer = s.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(object) }),
        )?;
        let expires = answer
            .get("expires_at_epoch")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("{} is not live", hex::encode(object)))?;
        latest = latest.max(expires);
        ends.push((object, expires));
    }
    let end = latest.saturating_add(extra);
    for (object, expires) in ends {
        composite_put::renew_to(s, object, end, end.saturating_sub(expires), 0)?;
    }
    println!("{name}: {} objects run to epoch {end}", objects.len());
    Ok(())
}

/// `bud bns site-status`: each object of the site and the first epoch at
/// which one of them lapses.
pub(super) fn run_status(rpc: &str, name: &str) -> Result<(), String> {
    let (content, manifest) = served_manifest(rpc, name)?;
    let mut rows = Vec::new();
    let mut earliest: Option<u64> = None;
    let mut all_live = true;
    let mut route_of: BTreeMap<ObjectKey, Vec<&str>> = BTreeMap::new();
    for (route, r) in &manifest.routes {
        route_of
            .entry(r.content.object_commitment)
            .or_default()
            .push(route);
    }
    for object in site_objects(&content, &manifest) {
        let object_hex = hex::encode(object);
        let answer = rpc_call(
            rpc,
            "bud_storageGetObject",
            json!([{ "object": object_hex }]),
        )?;
        let status = answer
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let expires = answer.get("expires_at_epoch").and_then(Value::as_u64);
        all_live &= status == "live";
        if let Some(e) = expires {
            earliest = Some(earliest.map_or(e, |x| x.min(e)));
        }
        rows.push(json!({
            "object": object_hex,
            "routes": if object == content.object_commitment {
                vec!["(manifest)"]
            } else {
                route_of.get(&object).cloned().unwrap_or_default()
            },
            "status": status,
            "expires_at_epoch": expires,
            "custody_confirmed": answer.get("custody_confirmed"),
        }));
    }
    println!(
        "{}",
        super::super::shown_json(&json!({
            "name": name,
            "index": manifest.index,
            "all_live": all_live,
            "lapses_at_epoch": earliest,
            "checked_at": unix_now(),
            "objects": rows,
        }))
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::bud::content_id::ContentId;
    use budlum_core::web_gateway::resolve::route_of;

    /// The chain and the holders as a map: objects by commitment, the
    /// owner of each and what each holder took, in the order it happened.
    #[derive(Default)]
    struct Fake {
        bytes: BTreeMap<ObjectKey, Vec<u8>>,
        live: BTreeMap<ObjectKey, Held>,
        delivered: BTreeSet<ObjectKey>,
        name: Option<ContentRef>,
        log: Vec<String>,
        max: u64,
        /// The object another account registers just before this wallet.
        raced: Option<ObjectKey>,
        /// What the wallet's drive and its other names stand on.
        elsewhere: BTreeSet<ObjectKey>,
        /// The name's content does not read.
        unread: bool,
    }

    fn reference(bytes: &[u8]) -> ContentRef {
        let id = ContentId::public(bytes);
        // Any nonzero key distinct per content stands in for the commitment.
        let mut commitment = id.digest;
        commitment[0] ^= 0xa5;
        ContentRef::new(id, commitment, None).expect("a public reference")
    }

    impl SiteBackend for Fake {
        fn max_object_bytes(&mut self) -> Result<u64, String> {
            Ok(self.max)
        }
        fn file_len(&mut self, path: &Path) -> Result<u64, String> {
            Ok(std::fs::metadata(path).map_err(|e| e.to_string())?.len())
        }
        fn content_of(&mut self, path: &Path) -> Result<ContentRef, String> {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            let r = reference(&bytes);
            self.bytes.insert(r.object_commitment, bytes);
            Ok(r)
        }
        fn publish_long(&mut self, path: &Path) -> Result<ContentRef, String> {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            let r = reference(&bytes);
            self.log
                .push(format!("compose {}", hex::encode(r.object_commitment)));
            self.live
                .insert(r.object_commitment, Held::Own { confirmed: true });
            self.delivered.insert(r.object_commitment);
            self.bytes.insert(r.object_commitment, bytes);
            Ok(r)
        }
        fn held(&mut self, content: &ContentRef) -> Result<Held, String> {
            Ok(match self.live.get(&content.object_commitment) {
                Some(Held::Own { .. }) => Held::Own {
                    confirmed: self.delivered.contains(&content.object_commitment),
                },
                Some(h) => *h,
                None => Held::Absent,
            })
        }
        fn register(&mut self, paths: &[&Path]) -> Result<(), String> {
            for path in paths {
                let r = reference(&std::fs::read(path).map_err(|e| e.to_string())?);
                if self.raced == Some(r.object_commitment) {
                    self.live.insert(r.object_commitment, Held::Other);
                    continue;
                }
                self.live
                    .insert(r.object_commitment, Held::Own { confirmed: false });
                self.log
                    .push(format!("register {}", hex::encode(r.object_commitment)));
            }
            Ok(())
        }
        fn deliver(&mut self, path: &Path) -> Result<(), String> {
            let r = reference(&std::fs::read(path).map_err(|e| e.to_string())?);
            if !self.live.contains_key(&r.object_commitment) {
                return Err("delivered before registration".into());
            }
            self.delivered.insert(r.object_commitment);
            self.log
                .push(format!("deliver {}", hex::encode(r.object_commitment)));
            Ok(())
        }
        fn align(&mut self, objects: &[ObjectKey]) -> Result<(), String> {
            self.log.push(format!("align {}", objects.len()));
            Ok(())
        }
        fn name_state(&mut self, _name: &str) -> Result<NameState, String> {
            let manifest = self
                .name
                .and_then(|c| self.bytes.get(&c.object_commitment))
                .and_then(|b| SiteManifest::from_json_bytes(b).ok());
            Ok(NameState {
                content: self.name,
                manifest,
                unread: self.unread.then(|| "no holder answered".to_owned()),
            })
        }
        fn used_elsewhere(&mut self, _name: &str) -> Result<BTreeSet<ObjectKey>, String> {
            Ok(self.elsewhere.clone())
        }
        fn bind(&mut self, _name: &str, manifest: &ContentRef) -> Result<(), String> {
            let pending = self
                .live
                .keys()
                .filter(|k| !self.delivered.contains(*k))
                .count();
            self.log.push(format!("bind with {pending} undelivered"));
            self.name = Some(*manifest);
            Ok(())
        }
        fn delete(&mut self, object: &ObjectKey) -> Result<(), String> {
            self.live.remove(object);
            self.log.push(format!("delete {}", hex::encode(object)));
            Ok(())
        }
    }

    fn site_dir(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for (rel, bytes) in files {
            let path = dir.path().join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("mkdir");
            }
            std::fs::write(path, bytes).expect("write");
        }
        dir
    }

    fn run(fake: &mut Fake, dir: &Path, prune: bool) -> Published {
        let (index, files) = walk(dir).expect("walk");
        let manifest = tempfile::NamedTempFile::new().expect("manifest file");
        publish(
            fake,
            "alice.bud",
            &index,
            &files,
            None,
            prune,
            manifest.path(),
        )
        .expect("publish")
    }

    fn fake() -> Fake {
        Fake {
            max: 1 << 20,
            ..Fake::default()
        }
    }

    #[test]
    fn a_published_site_is_served_by_the_gateway_from_its_manifest() {
        let dir = site_dir(&[
            ("index.html", b"<h1>alice</h1>"),
            ("css/site.css", b"h1{color:red}"),
            ("img/logo.svg", b"<svg/>"),
        ]);
        let mut fake = fake();
        let done = run(&mut fake, dir.path(), false);
        // The name points at the manifest, and the manifest bytes are what
        // the gateway parses.
        let bound = fake.name.expect("the name is bound");
        assert_eq!(bound, done.manifest);
        let raw = fake.bytes.get(&bound.object_commitment).expect("manifest");
        assert!(bound.content_id.matches_public(raw));
        let manifest = SiteManifest::from_json_bytes(raw).expect("the gateway reads it");
        for (path, body, mime) in [
            ("/", &b"<h1>alice</h1>"[..], "text/html"),
            ("/css/site.css", b"h1{color:red}", "text/css"),
            ("/img/logo.svg", b"<svg/>", "image/svg+xml"),
        ] {
            let route = route_of(&manifest, path).expect("the route resolves");
            assert_eq!(route.mime, mime);
            let held = fake
                .bytes
                .get(&route.content.object_commitment)
                .expect("the route names a held object");
            assert!(route.content.content_id.matches_public(held));
            assert_eq!(held.as_slice(), body);
        }
        assert!(route_of(&manifest, "/missing.html").is_err());
        // Each file is its own object; the old one-object bundle is gone.
        assert_eq!(done.uploaded.len(), 3);
    }

    #[test]
    fn publish_site_delivers_every_share_before_it_returns() {
        let dir = site_dir(&[("index.html", b"<p>one</p>"), ("a.css", b"p{}")]);
        let mut fake = fake();
        run(&mut fake, dir.path(), false);
        // Three objects (two files and the manifest), each registered, then
        // delivered, and the name moves last with nothing undelivered.
        let registers = fake
            .log
            .iter()
            .filter(|l| l.starts_with("register"))
            .count();
        let delivers = fake.log.iter().filter(|l| l.starts_with("deliver")).count();
        assert_eq!((registers, delivers), (3, 3));
        let bind_at = fake
            .log
            .iter()
            .position(|l| l.starts_with("bind"))
            .expect("bound");
        assert_eq!(fake.log[bind_at], "bind with 0 undelivered");
        assert!(
            fake.log[..bind_at]
                .iter()
                .filter(|l| l.starts_with("deliver"))
                .count()
                == 3
        );
        assert_eq!(
            fake.log.last().map(String::as_str),
            Some("bind with 0 undelivered")
        );
    }

    #[test]
    fn a_file_another_account_registered_first_does_not_reach_the_name() {
        let dir = site_dir(&[("index.html", b"<h1>alice</h1>")]);
        let mut fake = fake();
        fake.raced = Some(reference(b"<h1>alice</h1>").object_commitment);
        let (index, files) = walk(dir.path()).expect("walk");
        let manifest = tempfile::NamedTempFile::new().expect("manifest file");
        let error = publish(
            &mut fake,
            "alice.bud",
            &index,
            &files,
            None,
            false,
            manifest.path(),
        )
        .expect_err("the key belongs to another account");
        assert!(error.contains("run the same command again"), "{error}");
        assert!(fake.name.is_none() && fake.delivered.is_empty());
    }

    #[test]
    fn a_second_publish_uploads_only_changed_files() {
        let dir = site_dir(&[
            ("index.html", b"<p>v1</p>"),
            ("keep.css", b"p{}"),
            ("gone.txt", b"old"),
        ]);
        let mut fake = fake();
        let first = run(&mut fake, dir.path(), false);
        std::fs::write(dir.path().join("index.html"), b"<p>v2</p>").expect("edit");
        std::fs::remove_file(dir.path().join("gone.txt")).expect("remove");
        fake.log.clear();
        let second = run(&mut fake, dir.path(), true);
        assert_eq!(second.uploaded, vec!["/index.html".to_owned()]);
        assert_eq!(second.kept, vec!["/keep.css".to_owned()]);
        assert_ne!(first.manifest, second.manifest);
        // Two objects registered: the changed page and the new manifest.
        let registers = fake
            .log
            .iter()
            .filter(|l| l.starts_with("register"))
            .count();
        assert_eq!(registers, 2);
        // Prune deletes the old page, the removed file and the old manifest.
        assert_eq!(second.pruned.len(), 3);
        assert!(second.pruned.contains(&first.manifest.object_commitment));
        // An unchanged site moves nothing and uploads nothing.
        fake.log.clear();
        let third = run(&mut fake, dir.path(), false);
        assert!(third.uploaded.is_empty());
        assert!(!fake
            .log
            .iter()
            .any(|l| l.starts_with("register") || l.starts_with("bind")));
    }

    #[test]
    fn prune_leaves_what_the_wallet_stands_on_elsewhere() {
        let dir = site_dir(&[
            ("index.html", b"<p>v1</p>"),
            ("logo.svg", b"<svg/>"),
            ("gone.txt", b"old"),
        ]);
        let mut fake = fake();
        run(&mut fake, dir.path(), false);
        let logo = reference(b"<svg/>").object_commitment;
        fake.elsewhere.insert(logo);
        std::fs::remove_file(dir.path().join("logo.svg")).expect("remove");
        std::fs::remove_file(dir.path().join("gone.txt")).expect("remove");
        // A name whose content does not read is not pruned, and nothing is
        // paid for before that is said.
        fake.unread = true;
        fake.log.clear();
        let (index, files) = walk(dir.path()).expect("walk");
        let manifest = tempfile::NamedTempFile::new().expect("manifest file");
        publish(
            &mut fake,
            "alice.bud",
            &index,
            &files,
            None,
            true,
            manifest.path(),
        )
        .expect_err("what the name holds is unknown");
        assert!(fake.log.is_empty());
        fake.unread = false;
        let done = run(&mut fake, dir.path(), true);
        assert!(fake.live.contains_key(&logo) && !done.pruned.contains(&logo));
        assert!(done.pruned.contains(&reference(b"old").object_commitment));
    }

    #[test]
    fn a_names_answer_yields_its_own_and_its_subdomains_contents() {
        let json = |bytes| budlum_core::bns::types::content_ref_to_json(&reference(bytes));
        let full = json!({
            "content": json(&b"site"[..]),
            "subdomains": { "a": { "content": json(&b"sub"[..]) }, "b": { "content": null } },
        });
        let keys = |whole| -> Vec<ObjectKey> {
            contents_of(&full, whole)
                .expect("contents")
                .iter()
                .map(|c| c.object_commitment)
                .collect()
        };
        let sub = reference(b"sub").object_commitment;
        assert_eq!(keys(false), vec![sub]);
        assert_eq!(keys(true), vec![sub, reference(b"site").object_commitment]);
        assert!(contents_of(&json!({ "content": "x" }), true).is_err());
    }

    #[test]
    fn a_site_the_gateway_cannot_serve_is_refused_before_anything_is_paid() {
        let mut fake = fake();
        let no_index = site_dir(&[("about.html", b"x")]);
        assert!(walk(no_index.path()).is_err());
        let bad_type = site_dir(&[("index.html", b"x"), ("tool.exe", b"MZ")]);
        assert!(walk(bad_type.path()).is_err());
        // The long file would be stored before the manifest; the empty one
        // refuses the site first.
        fake.max = 4;
        let long = site_dir(&[("index.html", b"longer than four"), ("z.txt", b"")]);
        let (index, files) = walk(long.path()).expect("walk");
        let manifest = tempfile::NamedTempFile::new().expect("manifest file");
        assert!(publish(
            &mut fake,
            "alice.bud",
            &index,
            &files,
            None,
            false,
            manifest.path()
        )
        .is_err());
        assert!(fake.log.is_empty());
    }

    #[test]
    fn a_site_file_longer_than_one_object_is_published_as_a_composite() {
        let mut fake = fake();
        fake.max = 64;
        let film = vec![7u8; 1_000];
        let site = site_dir(&[("index.html", b"<video src=film.mp4>"), ("film.mp4", &film)]);
        let first = run(&mut fake, site.path(), false);
        let manifest =
            SiteManifest::from_json_bytes(&fake.bytes[&first.manifest.object_commitment])
                .expect("manifest");
        // The manifest names the map the parts stand under, and the name
        // moved only after it was stored.
        let route = route_of(&manifest, "/film.mp4").expect("route");
        assert_eq!(route.content, reference(&film));
        assert_eq!(route.mime, "video/mp4");
        assert!(fake.log[0].starts_with("compose "));
        assert_eq!(
            fake.log.last().map(String::as_str),
            Some("bind with 0 undelivered")
        );
        assert!(first.uploaded.contains(&"/film.mp4".to_owned()));
        // Every object of the site is brought to one end, the map included.
        assert!(fake.log.contains(&"align 3".to_owned()), "{:?}", fake.log);
        let second = run(&mut fake, site.path(), true);
        assert!(second.kept.contains(&"/film.mp4".to_owned()));
        assert!(second.pruned.is_empty());
        // Replaced by a page, the old map is pruned.
        let page = site_dir(&[("index.html", b"<p>no film</p>")]);
        let third = run(&mut fake, page.path(), true);
        assert!(third.pruned.contains(&reference(&film).object_commitment));
    }
}
