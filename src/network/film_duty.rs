//! The machine beside the node: opening a public content from the network,
//! to vote on a shorter one of it ([`Judge`]) or to look for one
//! ([`deepen`]).
//!
//! The node never plays a video itself. The helper runs as a process of its
//! own with its own bounds ([`Machine`]); a node without it does not vote.
//! Everything here runs beside the loops, on a blocking thread.

use crate::bud::duty::{read_plan, DutyTask, ReadObject};
use crate::bud::film_process::{cover_of, Machine, MachineError};
use crate::bud::gateway_spool::StoredObject;
use crate::bud::limits::Profile;
use crate::bud::pipeline::{PipelineError, SpacePlan};
use crate::bud::registry::ObjectKey;
use crate::bud::stream::{
    held, view_stream_or_film, FileSource, MadeFilm, Seen, SegmentFetch, StreamUpload,
};
use crate::bud::tx::BudTx;
use crate::chain::chain_actor::ChainHandle;
use crate::network::custody_duty::gather_member;
use crate::network::node::NodeClient;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Blocks until a content that was not to be had is asked for again.
const RETRY_BLOCKS: u64 = 60;
/// Seconds between two looks of [`deepen`].
const LOOK_SECS: u64 = 60;
/// Objects one look passes over.
const PASSED_PER_LOOK: usize = 1_024;
/// Seconds a registered video is waited for before it is given up.
const OFFER_SECS: u64 = 24 * 60 * 60;
/// Seconds until a proposal that is not on chain is sent again.
const RESEND_SECS: u64 = 15 * 60;
/// Offers under way at once.
const MAX_OFFERS: usize = 8;

/// Why a content was not opened.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Unread {
    /// The object itself is wrong: whoever opens it finds the same.
    Faulty(String),
    /// Something was missing here and now; it says nothing of the object.
    Missing(String),
}

impl From<std::io::Error> for Unread {
    fn from(e: std::io::Error) -> Self {
        Self::Missing(e.to_string())
    }
}

/// A file gone with its value.
struct Scrap(PathBuf);

impl Scrap {
    fn new(dir: &Path) -> Self {
        let random = crate::bud::pipeline::fresh_sealed_salt();
        let name = hex::encode(random.get(..12).unwrap_or_default());
        Self(dir.join(format!("{SCRAP}{name}")))
    }
}

/// What every file of the directory is called first.
const SCRAP: &str = "film-";

impl Drop for Scrap {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Make `dir`, and clear what a former run left there.
fn clear(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with(SCRAP) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Whether the network, not the object, is behind `e`.
const fn is_missing(e: &PipelineError) -> bool {
    matches!(
        e,
        PipelineError::SegmentMissing(_) | PipelineError::Fountain(_) | PipelineError::Limit(_)
    )
}

/// What the helper's end says of the video it was given.
fn told(e: MachineError) -> Unread {
    match e {
        // A process that was killed or ran out of memory proves nothing.
        MachineError::Failed(why)
            if !why.starts_with("signal") && !why.contains("memory allocation") =>
        {
            Unread::Faulty(why)
        }
        other => Unread::Missing(other.to_string()),
    }
}

/// Opens public contents from the network into files of `dir`.
struct Opener {
    rt: tokio::runtime::Handle,
    chain: ChainHandle,
    client: NodeClient,
    node: [u8; 32],
    dir: PathBuf,
    machine: Machine,
}

impl Opener {
    /// Open the last object of `plan`, and every one it leans on first.
    ///
    /// Blocks: it runs on a blocking thread.
    fn open(&self, plan: &[ReadObject]) -> Result<Scrap, Unread> {
        let mut opened: BTreeMap<ObjectKey, Scrap> = BTreeMap::new();
        let mut last = None;
        for (at, object) in plan.iter().enumerate() {
            let whole = at + 1 == plan.len();
            let file = self.open_one(object, &opened).map_err(|e| match e {
                // A source nobody can open makes no statement on the video.
                Unread::Faulty(why) if !whole => Unread::Missing(why),
                e => e,
            })?;
            if whole {
                last = Some(file);
            } else {
                opened.insert(object.object.0, file);
            }
        }
        last.ok_or_else(|| Unread::Missing("the object is gone".into()))
    }

    fn open_one(
        &self,
        read: &ReadObject,
        opened: &BTreeMap<ObjectKey, Scrap>,
    ) -> Result<Scrap, Unread> {
        let record = &read.object.1;
        let first = Scrap::new(&self.dir);
        let mut w = std::io::BufWriter::new(std::fs::File::create(&first.0)?);
        let seen = view_stream_or_film(record, None, &mut w, |index| {
            let missing = PipelineError::SegmentMissing(index);
            let member = usize::try_from(index)
                .ok()
                .and_then(|i| read.segments.get(i))
                .ok_or_else(|| missing.clone())?;
            let items = self.rt.block_on(gather_member(
                &self.chain,
                &self.client,
                &self.node,
                &read.object,
                member,
                false,
            ));
            if items.is_empty() {
                return Err(missing);
            }
            Ok(SegmentFetch {
                items,
                ..SegmentFetch::default()
            })
        })
        .map_err(|e| {
            if is_missing(&e) {
                Unread::Missing(format!("{e:?}"))
            } else {
                Unread::Faulty(format!("{e:?}"))
            }
        })?;
        w.flush()?;
        drop(w);
        let film = match seen {
            Seen::Content(_) => return Ok(first),
            Seen::Film(film) => film,
        };
        let sources: Vec<PathBuf> = read
            .bases
            .iter()
            .map(|b| opened.get(b).map(|s| s.0.clone()))
            .collect::<Option<_>>()
            .ok_or_else(|| Unread::Missing("a source was not opened".into()))?;
        let content = Scrap::new(&self.dir);
        self.machine
            .play(&first.0, film.content_len, &sources, &content.0)
            .map_err(told)?;
        drop(first);
        let mut played = std::io::BufReader::new(std::fs::File::open(&content.0)?);
        film.accept(&mut played)
            .map_err(|e| Unread::Faulty(format!("{e:?}")))?;
        Ok(content)
    }
}

type Pair = (ObjectKey, ObjectKey);

/// Opens the re-encodings this node was drawn to judge, one at a time.
pub(super) struct Judge {
    dir: PathBuf,
    running: Option<(Pair, JoinHandle<Result<(), Unread>>)>,
    found: BTreeMap<Pair, bool>,
    again: BTreeMap<Pair, u64>,
    said_absent: bool,
}

impl Judge {
    pub(super) fn new(dir: PathBuf) -> Self {
        clear(&dir);
        Self {
            dir,
            running: None,
            found: BTreeMap::new(),
            again: BTreeMap::new(),
            said_absent: false,
        }
    }

    /// The votes this node can give of those `due`, and the next one looked
    /// into.
    pub(super) async fn votes(
        &mut self,
        (chain, client): (&ChainHandle, &NodeClient),
        node: [u8; 32],
        due: &[Pair],
        height: u64,
    ) -> Vec<DutyTask> {
        if self.running.as_ref().is_some_and(|(_, t)| t.is_finished()) {
            if let Some((pair, task)) = self.running.take() {
                self.note(
                    pair,
                    task.await
                        .unwrap_or_else(|e| Err(Unread::Missing(e.to_string()))),
                    height,
                );
            }
        }
        self.found.retain(|pair, _| due.contains(pair));
        self.again.retain(|pair, _| due.contains(pair));
        if self.running.is_none() {
            let next = due.iter().find(|pair| {
                !self.found.contains_key(*pair)
                    && self.again.get(*pair).is_none_or(|at| *at <= height)
            });
            if let Some(pair) = next {
                self.start((chain, client), node, *pair, height).await;
            }
        }
        self.found
            .iter()
            .map(|(&(old, new), &accept)| DutyTask::Vote { old, new, accept })
            .collect()
    }

    fn note(&mut self, pair: Pair, opened: Result<(), Unread>, height: u64) {
        let new = hex::encode(pair.1);
        match opened {
            Ok(()) => {
                self.found.insert(pair, true);
            }
            Err(Unread::Faulty(why)) => {
                tracing::warn!("the re-encoding {new} does not give its content: {why}");
                self.found.insert(pair, false);
            }
            Err(Unread::Missing(why)) => {
                tracing::info!("the re-encoding {new} was not opened, no vote yet: {why}");
                self.again.insert(pair, height.saturating_add(RETRY_BLOCKS));
            }
        }
    }

    async fn start(
        &mut self,
        (chain, client): (&ChainHandle, &NodeClient),
        node: [u8; 32],
        pair: Pair,
        height: u64,
    ) {
        let machine = match Machine::find() {
            Ok(machine) => machine,
            Err(e) => {
                if !std::mem::replace(&mut self.said_absent, true) {
                    tracing::warn!("this node votes on no re-encoding: {e}");
                }
                self.again.insert(pair, height.saturating_add(RETRY_BLOCKS));
                return;
            }
        };
        let plan = chain
            .bud_read(move |registry| read_plan(registry, &pair.1, &node))
            .await
            .flatten();
        let Some(plan) = plan else {
            self.again.insert(pair, height.saturating_add(RETRY_BLOCKS));
            return;
        };
        let opener = Opener {
            rt: tokio::runtime::Handle::current(),
            chain: chain.clone(),
            client: client.clone(),
            node,
            dir: self.dir.clone(),
            machine,
        };
        self.running = Some((
            pair,
            tokio::task::spawn_blocking(move || opener.open(&plan).map(drop)),
        ));
    }
}

/// A video written, coded and in the delivery queue.
struct Written {
    register: BudTx,
    new: ObjectKey,
}

/// Look for a shorter video of `old`: open it, ask this node's index what is
/// near, open that, and write the content as its difference. `None` when
/// nothing worth offering came out.
///
/// Blocks: it runs on a blocking thread.
fn write_shorter(opener: &Opener, old: ObjectKey, spool: &Path) -> Result<Option<Written>, Unread> {
    let ask = |key: ObjectKey| {
        let node = opener.node;
        opener
            .rt
            .block_on(
                opener
                    .chain
                    .bud_read(move |registry| read_plan(registry, &key, &node)),
            )
            .flatten()
            .ok_or_else(|| Unread::Missing("the object is gone".into()))
    };
    let content = opener.open(&ask(old)?)?;
    let len = std::fs::metadata(&content.0)?.len();
    let left = Scrap::new(&opener.dir);
    opener
        .machine
        .traces(&content.0, len, &left.0)
        .map_err(told)?;
    let left: serde_json::Value = serde_json::from_slice(&std::fs::read(&left.0)?)
        .map_err(|e| Unread::Missing(e.to_string()))?;
    let near = opener
        .rt
        .block_on(opener.chain.bud_rpc(
            "bud_storageFindBase",
            serde_json::json!({ "traces": left.get("traces"), "looks": left.get("looks") }),
        ))
        .map_err(|e| Unread::Missing(e.to_owned()))?
        .map_err(Unread::Missing)?;

    // What leans on the object itself cannot make it shorter.
    let mut beside: Vec<(ObjectKey, Scrap)> = Vec::new();
    for key in near
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| hex::decode(c.get("object")?.as_str()?).ok())
        .filter_map(|b| ObjectKey::try_from(b).ok())
        .filter(|key| *key != old)
    {
        let plan = ask(key)?;
        if plan.iter().any(|o| o.object.0 == old) {
            continue;
        }
        if let Ok(file) = opener.open(&plan) {
            beside.push((key, file));
        }
    }
    let files: Vec<PathBuf> = beside.iter().map(|(_, f)| f.0.clone()).collect();
    let film = Scrap::new(&opener.dir);
    if opener
        .machine
        .write(&content.0, &files, &film.0)
        .map_err(told)?
        .is_none()
    {
        return Ok(None);
    }
    // The cover calls its sources by name; the record by object.
    let cover = cover_of(&film.0).map_err(told)?;
    let keys: Vec<ObjectKey> = beside.iter().map(|(key, _)| *key).collect();
    let names = opener.rt.block_on(opener.chain.bud_read(move |registry| {
        keys.into_iter()
            .filter_map(|key| Some((registry.object(&key)?.record.reference.name?, key)))
            .collect::<BTreeMap<_, _>>()
    }));
    let names = names.ok_or_else(|| Unread::Missing("the node stops".into()))?;
    let Some(mut sources) = cover
        .sources
        .iter()
        .map(|name| names.get(name).copied())
        .collect::<Option<Vec<ObjectKey>>>()
    else {
        return Ok(None);
    };
    sources.sort_unstable();
    let film_len = std::fs::metadata(&film.0)?.len();
    let asked = sources.clone();
    let terms = opener
        .rt
        .block_on(opener.chain.bud_read(move |registry| {
            let record = &registry.object(&old)?.record;
            if film_len >= record.object_len {
                return None;
            }
            let offer = registry.reencode_offer(&old, film_len, &asked)?;
            let plan = SpacePlan::of(
                &Profile::P0,
                registry.params(),
                registry.epoch(),
                record.class,
            )
            .ok()?;
            Some((offer, plan, registry.params().limits))
        }))
        .flatten();
    let Some((offer, plan, limits)) = terms else {
        return Ok(None);
    };
    let source = FileSource::open(&content.0)?;
    let coded = |e: PipelineError| Unread::Missing(format!("{e:?}"));
    let upload = StreamUpload::film(
        &source,
        None,
        MadeFilm {
            file: held(film.0.clone()),
            len: film_len,
            sources: &sources,
        },
        &Profile::P0,
        &limits,
        plan,
    )
    .map_err(coded)?;
    let (record, roots) = upload.record().map_err(coded)?;
    let head = upload.film_head(&roots).map_err(coded)?;
    let new = record.commitment;
    let stored = StoredObject::of_stream(spool, upload).map_err(Unread::Missing)?;
    opener
        .rt
        .block_on(opener.chain.bud_keep_object(stored, opener.node))
        .map_err(Unread::Missing)?;
    Ok(Some(Written {
        register: BudTx::RegisterFilm {
            record,
            sources,
            head,
            lifetime_epochs: offer.lifetime_epochs,
            max_fee: Some(crate::bud::fees::fee_bound(offer.fee)),
        },
        new,
    }))
}

/// A video this gateway registered to propose it.
struct Offer {
    pair: Pair,
    since: std::time::Instant,
    /// When its proposal was last sent.
    proposed: Option<std::time::Instant>,
}

/// Where a registered video stands.
enum Offered {
    /// Not on chain, or not whole at its holders yet.
    Waiting,
    /// Ready to be proposed under this bond.
    Ready(u64),
    /// Proposed, refused or gone: nothing is left to do.
    Over,
}

/// The writing of one video beside the loop.
type Work = JoinHandle<Result<Option<Written>, Unread>>;

/// `[gateway] deepen`: while the machine has nothing else to do, look
/// through the public objects one after the other for one that a content
/// that came later makes shorter. A video that saves more than it costs is
/// registered by this gateway and proposed. Every transaction goes through
/// `send`, the queue of the loop that owns the gateway's nonces.
pub async fn deepen(
    chain: ChainHandle,
    client: NodeClient,
    gateway: crate::core::address::Address,
    (dir, spool): (PathBuf, PathBuf),
    send: mpsc::Sender<BudTx>,
) {
    clear(&dir);
    let node = *gateway.as_bytes();
    let mut after: Option<ObjectKey> = None;
    let mut offers: Vec<Offer> = Vec::new();
    let mut work: Option<(ObjectKey, Work)> = None;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(LOOK_SECS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let mut open = Vec::new();
        for mut offer in std::mem::take(&mut offers) {
            let (old, new) = offer.pair;
            let stands = chain
                .bud_read(move |registry| offered(registry, &node, &old, &new))
                .await;
            match stands {
                Some(Offered::Ready(max_bond)) => {
                    // A proposal that did not land is sent again.
                    if offer
                        .proposed
                        .is_none_or(|at| at.elapsed().as_secs() >= RESEND_SECS)
                    {
                        let propose = BudTx::ReencodeObject { old, new, max_bond };
                        if send.send(propose).await.is_err() {
                            return;
                        }
                        offer.proposed = Some(std::time::Instant::now());
                    }
                    open.push(offer);
                }
                Some(Offered::Waiting) if offer.since.elapsed().as_secs() < OFFER_SECS => {
                    open.push(offer);
                }
                Some(_) => {}
                None => return,
            }
        }
        offers = open;
        match work.take() {
            Some((old, task)) if task.is_finished() => match task.await {
                Ok(Ok(Some(written))) => {
                    if send.send(written.register).await.is_err() {
                        return;
                    }
                    offers.push(Offer {
                        pair: (old, written.new),
                        since: std::time::Instant::now(),
                        proposed: None,
                    });
                }
                Ok(Ok(None)) => {}
                Ok(Err(Unread::Faulty(why) | Unread::Missing(why))) => {
                    tracing::debug!("{} was not deepened: {why}", hex::encode(old));
                }
                Err(e) => tracing::error!("a deepening job stopped: {e}"),
            },
            Some(running) => {
                work = Some(running);
                continue;
            }
            None => {}
        }
        if offers.len() >= MAX_OFFERS {
            continue;
        }
        let Ok(machine) = Machine::find() else {
            continue;
        };
        let from = after;
        let Some((found, last)) = chain
            .bud_read(move |registry| registry.next_to_reencode(from.as_ref(), PASSED_PER_LOOK))
            .await
        else {
            return;
        };
        after = last;
        let Some(old) = found else { continue };
        let opener = Opener {
            rt: tokio::runtime::Handle::current(),
            chain: chain.clone(),
            client: client.clone(),
            node,
            dir: dir.clone(),
            machine,
        };
        let spool = spool.clone();
        work = Some((
            old,
            tokio::task::spawn_blocking(move || write_shorter(&opener, old, &spool)),
        ));
    }
}

fn offered(
    registry: &crate::bud::registry::BudRegistry,
    gateway: &[u8; 32],
    old: &ObjectKey,
    new: &ObjectKey,
) -> Offered {
    if registry.object(old).is_none() || registry.reencoding(old).is_some() {
        return Offered::Over;
    }
    let Some(entry) = registry.object(new) else {
        return Offered::Waiting;
    };
    if !entry.custody_confirmed {
        return Offered::Waiting;
    }
    registry
        .reencode_quote(gateway, old, new)
        .map_or(Offered::Over, |quote| Offered::Ready(quote.bond))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_proven_fault_is_a_vote_against() {
        let mut judge = Judge::new(std::env::temp_dir().join("budlum-judge-test"));
        let pair = |n: u8| ([n; 32], [n + 100; 32]);
        judge.note(pair(1), Ok(()), 10);
        judge.note(pair(2), Err(Unread::Faulty("other content".into())), 10);
        judge.note(
            pair(3),
            Err(Unread::Missing("no holder answers".into())),
            10,
        );
        assert_eq!(judge.found.get(&pair(1)), Some(&true));
        assert_eq!(judge.found.get(&pair(2)), Some(&false));
        assert_eq!(judge.found.get(&pair(3)), None);
        assert_eq!(judge.again.get(&pair(3)), Some(&(10 + RETRY_BLOCKS)));
    }

    #[test]
    fn a_killed_or_slow_machine_proves_nothing() {
        for e in [
            MachineError::Slow,
            MachineError::Absent,
            MachineError::Failed("signal: 9 (SIGKILL)".into()),
            MachineError::Failed("memory allocation of 12 bytes failed".into()),
        ] {
            assert!(matches!(told(e), Unread::Missing(_)));
        }
        assert!(matches!(
            told(MachineError::Failed("a scene does not parse".into())),
            Unread::Faulty(_)
        ));
    }
}
