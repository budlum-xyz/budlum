//! The gateway's delivery queue: an object coded by an upload session
//! (`bud_storageUploadFinish`) waits here until its owner's registration is
//! on chain and its placement is drawn; its shares are then cut and handed
//! out as pushes the node sends to each holder on `/budlum/bud/custody/2`
//! (`crate::network::gateway_delivery`). `bud_storageUploadStatus` reports
//! how many shares reached their holders.
//!
//! The queue is bounded in objects and in bytes held; a full queue refuses
//! new upload sessions. An object whose registration does not appear in
//! time is dropped with its symbols wiped; so is a delivered one, once its
//! status has been kept for a while.
//!
//! The shares go to the registration of the account that uploaded, under
//! whatever key it stands. An account that registered the same record first
//! owns the commitment's key and may delete what stands there, so its
//! registration is only served when the uploader's own does not appear.
//!
//! A gateway with a spool directory keeps no symbols: an object waits on
//! disk ([`StoredObject`]), its shares are coded again segment by segment
//! as they are sent, and the queue comes back after a restart.

use super::client::{shares_from_answer, Cutter, Share};
use super::custody::prove_segment_root;
use super::fountain::Symbol;
use super::gateway_spool::{Manifest, SegmentJob, StoredObject};
use super::pipeline::{segment_hints, ObjectRecord, PreparedUpload};
use super::registry::{Address, BudQuery, BudRegistry, ObjectKey};
use super::segment::SegmentHint;
use super::symbol_protocol::{VerifiedSymbolItem, MAX_SYMBOLS_PER_REQUEST};
use super::upload::FinishedUploadSession;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroize;

/// The most objects the queue holds at once.
const MAX_QUEUED_OBJECTS: usize = 32;

/// The most symbol bytes the queue holds at once.
const MAX_QUEUED_BYTES: u64 = 512 << 20;

/// How long an object waits for its registration before it is dropped.
const REGISTRATION_WAIT_SECS: u64 = 3_600;

/// How long a delivered object's status is kept.
const STATUS_KEEP_SECS: u64 = 3_600;

/// Segments of one stored object coded for delivery in one round.
const SEGMENTS_PER_ROUND: usize = 4;

/// How long the shares of a registered object are offered after enough
/// holders have theirs. A holder that comes later is repaired by the others.
const OFFER_SECS: u64 = 6 * 3_600;

/// How long a registered object that is not whole at its holders yet waits
/// for the next share to arrive. A holder that has not taken its share by
/// then is a holder the registry's own repair replaces, and the symbols it is
/// owed must not hold the queue.
const DELIVERY_WAIT_SECS: u64 = 86_400;

/// How long another account's registration of the same record stands alone
/// before it is taken for the one the uploader meant. The uploader's own, sent
/// about the same time, is in a block by then.
const FOREIGN_WAIT_SECS: u64 = 120;

/// Why the queue refused an object.
///
/// Convenience: the refusal of `DeliveryQueue::enqueue`, which `src/bud/rpc.rs` calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    /// The queue is full: try again later or upload through another gateway.
    Full,
    /// The object could not be written to the spool.
    Disk(String),
}

/// One holder's share of one segment, sent as one or more pushes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ShareState {
    /// Not handed out yet, or handed back after a failure.
    Waiting,
    /// Handed out to the sender.
    Sending,
    /// Every batch reached the holder.
    Delivered,
}

/// A queued upload: the object's commitment and the account that uploaded it.
/// Two accounts may upload the same content, and each registers its own.
pub type UploadKey = (ObjectKey, Address);

/// One push to one holder: a batch of proven symbols of one segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push {
    /// The queued upload the push belongs to.
    pub upload: UploadKey,
    /// The holder the batch goes to.
    pub holder: Address,
    /// The key the object is registered under.
    pub object: ObjectKey,
    /// The segment.
    pub segment: u64,
    /// The symbols with their proofs.
    pub items: Vec<VerifiedSymbolItem>,
}

/// Where an object's symbols come from.
enum Body {
    /// Held in memory.
    Symbols {
        segments: Vec<Vec<Symbol>>,
        roots: Vec<[u8; 32]>,
        hints: Vec<SegmentHint>,
    },
    /// Coded again from the spool, segment by segment.
    Stored(Arc<StoredObject>),
}

struct Queued {
    record: ObjectRecord,
    body: Body,
    bytes: u64,
    queued_at: u64,
    /// When a holder last took a whole share, or the object was queued.
    moved_at: u64,
    /// The registration the shares are cut for.
    target: Option<ObjectKey>,
    /// When another account's registration was first seen without the
    /// uploader's own.
    foreign_since: Option<u64>,
    ticket: Option<[u8; 32]>,
    failed: Option<String>,
    /// Segments with a share still to deliver.
    todo: BTreeSet<u64>,
    /// The segment the next round of a stored object starts from.
    cursor: u64,
    /// Shares of delivered segments, no longer listed below.
    settled: usize,
    /// `(segment, holder)` -> its state and the batches still out.
    shares: BTreeMap<(u64, Address), (ShareState, usize)>,
    delivered_symbols: u64,
    delivered_at: Option<u64>,
}

impl Queued {
    fn wipe(&mut self) {
        if let Body::Symbols { segments, .. } = &mut self.body {
            for symbol in segments.iter_mut().flatten() {
                symbol.data.zeroize();
            }
            *segments = Vec::new();
        }
        self.bytes = 0;
    }

    fn new(record: ObjectRecord, body: Body, bytes: u64, queued_at: u64) -> Self {
        let todo = every_segment(&body);
        Self {
            record,
            body,
            bytes,
            queued_at,
            moved_at: queued_at,
            target: None,
            foreign_since: None,
            ticket: None,
            failed: None,
            todo,
            cursor: 0,
            settled: 0,
            shares: BTreeMap::new(),
            delivered_symbols: 0,
            delivered_at: None,
        }
    }

    /// The registration of `account` that holds this very record: under the
    /// commitment, or under the account's scoped key when another party holds
    /// the commitment. Another record under the same key is not this object's
    /// registration: anyone can write one.
    fn own_registration(&self, key: &UploadKey, registry: &BudRegistry) -> Option<ObjectKey> {
        let (commitment, account) = key;
        [
            *commitment,
            BudRegistry::claimant_scoped_key(commitment, account),
        ]
        .into_iter()
        .find(|at| {
            registry
                .object(at)
                .is_some_and(|o| o.owner == *account && o.record == self.record)
        })
    }

    /// Whether another account's registration of this very record holds the
    /// commitment.
    fn foreign_registration(&self, key: &UploadKey, registry: &BudRegistry) -> bool {
        registry.object(&key.0).map(|o| &o.record) == Some(&self.record)
    }

    /// Settle which registration the shares go to. What was sent for another
    /// one counts for nothing.
    fn aim(&mut self, key: &UploadKey, registry: &BudRegistry, now_sec: u64) {
        let target = self.own_registration(key, registry).or_else(|| {
            if !self.foreign_registration(key, registry) {
                self.foreign_since = None;
                return None;
            }
            let since = *self.foreign_since.get_or_insert(now_sec);
            (now_sec.saturating_sub(since) >= FOREIGN_WAIT_SECS).then_some(key.0)
        });
        if target != self.target {
            self.target = target;
            self.shares.clear();
            self.todo = every_segment(&self.body);
            (self.cursor, self.settled, self.delivered_symbols) = (0, 0, 0);
        }
    }

    /// The key the shares may go out under now: the object is not settled and
    /// its very record is on chain.
    fn due_under(
        &mut self,
        key: &UploadKey,
        registry: &BudRegistry,
        now_sec: u64,
    ) -> Option<ObjectKey> {
        if self.delivered_at.is_some() || self.failed.is_some() {
            return None;
        }
        self.aim(key, registry, now_sec);
        self.target
    }

    /// The segments a round looks at: all of an object in memory, the next
    /// few of a stored one.
    fn round(&self) -> Vec<u64> {
        match &self.body {
            Body::Symbols { .. } => self.todo.iter().copied().collect(),
            Body::Stored(_) => self
                .todo
                .range(self.cursor..)
                .chain(self.todo.range(..self.cursor))
                .take(SEGMENTS_PER_ROUND)
                .copied()
                .collect(),
        }
    }

    /// The shares of `segment` nobody was sent yet, marked as sending.
    /// `None` when its placement is not drawn.
    fn take_waiting(
        &mut self,
        key: &ObjectKey,
        segment: u64,
        registry: &BudRegistry,
        now_sec: u64,
    ) -> Option<Vec<Share>> {
        let shares = shares_from_answer(
            segment,
            &registry.query_json(&BudQuery::Segment(*key, segment)),
        );
        if shares.is_empty() {
            return None;
        }
        // A holder the registry replaced is owed nothing any more.
        let named: BTreeSet<Address> = shares.iter().map(|s| s.holder).collect();
        self.shares
            .retain(|(of, holder), _| *of != segment || named.contains(holder));
        let mut out = Vec::new();
        for share in shares {
            let slot = self
                .shares
                .entry((segment, share.holder))
                .or_insert((ShareState::Waiting, 0));
            if slot.0 == ShareState::Waiting {
                let batches = share.symbols.div_ceil(MAX_SYMBOLS_PER_REQUEST);
                *slot = (ShareState::Sending, batches as usize);
                out.push(share);
            }
        }
        self.settle(segment, now_sec);
        Some(out)
    }

    /// Settle `segment` once every share of it reached its holder.
    fn settle(&mut self, segment: u64, now_sec: u64) {
        let of_segment = (segment, [0u8; 32])..=(segment, [0xFF; 32]);
        let mut states = self.shares.range(of_segment.clone()).peekable();
        if states.peek().is_none() || !states.all(|(_, s)| s.0 == ShareState::Delivered) {
            return;
        }
        let holders: Vec<(u64, Address)> =
            self.shares.range(of_segment).map(|(at, _)| *at).collect();
        self.settled = self.settled.saturating_add(holders.len());
        for at in holders {
            self.shares.remove(&at);
        }
        self.todo.remove(&segment);
        if self.todo.is_empty() {
            self.delivered_at = Some(now_sec);
            self.wipe();
        }
    }
}

/// Every segment of `body`: what is left to deliver of a fresh object.
fn every_segment(body: &Body) -> BTreeSet<u64> {
    let segments = match body {
        Body::Symbols { segments, .. } => segments.len(),
        Body::Stored(object) => object.segments(),
    };
    (0..segments as u64).collect()
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The node's delivery queue.
#[derive(Default)]
pub struct DeliveryQueue {
    entries: BTreeMap<UploadKey, Queued>,
    spool: Option<PathBuf>,
}

impl DeliveryQueue {
    /// Keep objects in `dir` from now on, and take up those a former run
    /// left there.
    pub fn set_spool(&mut self, dir: PathBuf) {
        for manifest in Manifest::load_all(&dir) {
            let object = Arc::new(manifest.object);
            let key = (object.record.commitment, manifest.account);
            let mut entry = Queued::new(
                object.record.clone(),
                Body::Stored(Arc::clone(&object)),
                object.stored_bytes(),
                manifest.queued_at,
            );
            entry.ticket = manifest.ticket;
            self.entries.entry(key).or_insert(entry);
        }
        self.spool = Some(dir);
    }

    /// Bytes held now: symbols in memory, objects on disk.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.entries.values().map(|e| e.bytes).sum()
    }

    /// The spooled files the queue still reads.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.entries.values().filter_map(|e| match &e.body {
            Body::Stored(o) if e.delivered_at.is_none() => Some(o.file.as_str()),
            _ => None,
        })
    }

    /// The objects still to deliver from the spool.
    pub fn stored(&self) -> impl Iterator<Item = UploadKey> + '_ {
        self.entries
            .iter()
            .filter(|(_, e)| matches!(e.body, Body::Stored(_)) && e.delivered_at.is_none())
            .map(|(key, _)| *key)
    }

    /// The tickets of objects whose registration is not on chain yet.
    pub fn waiting_tickets<'a>(
        &'a self,
        registry: &'a BudRegistry,
    ) -> impl Iterator<Item = [u8; 32]> + 'a {
        self.entries
            .iter()
            .filter(|(key, e)| e.own_registration(key, registry).is_none())
            .filter_map(|(_, e)| e.ticket)
    }

    /// Objects still to deliver.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.delivered_at.is_none())
            .count()
    }

    /// Whether a new upload session may open: the queue has room for one
    /// more object.
    #[must_use]
    pub fn has_room(&self) -> bool {
        self.spool.is_some()
            || (self.pending() < MAX_QUEUED_OBJECTS && self.bytes() < MAX_QUEUED_BYTES)
    }

    /// Queue an object a spool job coded for `account`. One the same account
    /// already queued is kept as it is.
    ///
    /// # Errors
    ///
    /// [`DeliveryError::Disk`] when its manifest is not written.
    pub fn enqueue_stored(
        &mut self,
        object: StoredObject,
        account: Address,
        ticket: Option<[u8; 32]>,
        now_sec: u64,
    ) -> Result<(), DeliveryError> {
        let key = (object.record.commitment, account);
        if self
            .entries
            .get(&key)
            .is_some_and(|e| e.delivered_at.is_none() && e.failed.is_none())
        {
            return Ok(());
        }
        let manifest = Manifest {
            object,
            account,
            queued_at: now_sec,
            ticket,
        };
        if let Some(dir) = &self.spool {
            manifest
                .save(dir)
                .map_err(|e| DeliveryError::Disk(e.to_string()))?;
        }
        let object = Arc::new(manifest.object);
        let mut entry = Queued::new(
            object.record.clone(),
            Body::Stored(Arc::clone(&object)),
            object.stored_bytes(),
            now_sec,
        );
        entry.ticket = ticket;
        self.entries.insert(key, entry);
        Ok(())
    }

    /// Queue a finished session's object. One the same account already
    /// queued is kept as it is.
    ///
    /// # Errors
    ///
    /// [`DeliveryError::Full`] when it does not fit; its symbols are wiped.
    /// [`DeliveryError::Disk`] when the spool does not take it.
    pub fn enqueue(
        &mut self,
        mut done: FinishedUploadSession,
        now_sec: u64,
    ) -> Result<(), DeliveryError> {
        let key = (done.record.commitment, done.account);
        let segments = std::mem::take(&mut done.segments);
        if let Some(dir) = &self.spool {
            let upload = PreparedUpload {
                record: done.record.clone(),
                segments,
                segment_roots: std::mem::take(&mut done.segment_roots),
            };
            let kept =
                StoredObject::keep(dir, &upload).map_err(|e| DeliveryError::Disk(e.to_string()))?;
            return self.enqueue_stored(kept, done.account, None, now_sec);
        }
        let bytes = segments.iter().flatten().map(|s| s.data.len() as u64).sum();
        let body = Body::Symbols {
            hints: segment_hints(&done.record, &segments),
            segments,
            roots: std::mem::take(&mut done.segment_roots),
        };
        let mut entry = Queued::new(done.record.clone(), body, bytes, now_sec);
        if self.entries.contains_key(&key) {
            return Ok(());
        }
        if self.pending() >= MAX_QUEUED_OBJECTS
            || self.bytes().saturating_add(entry.bytes) > MAX_QUEUED_BYTES
        {
            entry.wipe();
            return Err(DeliveryError::Full);
        }
        self.entries.insert(key, entry);
        Ok(())
    }

    /// Drop the objects whose registration did not come in time, the ones
    /// whose holders did not take them in time and the delivered ones whose
    /// status was kept long enough, wiping their symbols.
    pub fn purge_expired(&mut self, registry: &BudRegistry, now_sec: u64) {
        self.entries.retain(|key, e| match e.delivered_at {
            Some(at) => now_sec.saturating_sub(at) <= STATUS_KEEP_SECS,
            None => {
                let waited = now_sec.saturating_sub(e.queued_at);
                let own = e.own_registration(key, registry);
                let at = own.or_else(|| e.foreign_registration(key, registry).then_some(key.0));
                match at.and_then(|at| registry.object(&at)) {
                    None => waited <= REGISTRATION_WAIT_SECS,
                    Some(o) if o.custody_confirmed => waited <= OFFER_SECS,
                    Some(_) => now_sec.saturating_sub(e.moved_at) <= DELIVERY_WAIT_SECS,
                }
            }
        });
    }

    /// The pushes due now: every share not yet handed out of every object
    /// in memory whose registration is on chain (the same record) and whose
    /// placement is drawn. Nothing is due before registration.
    pub fn due(&mut self, registry: &BudRegistry, now_sec: u64) -> Vec<Push> {
        self.purge_expired(registry, now_sec);
        let mut out = Vec::new();
        for (upload, e) in &mut self.entries {
            if matches!(e.body, Body::Stored(_)) {
                continue;
            }
            let Some(key) = e.due_under(upload, registry, now_sec) else {
                continue;
            };
            for segment in e.round() {
                let Some(shares) = e.take_waiting(&key, segment, registry, now_sec) else {
                    break;
                };
                let index = usize::try_from(segment).unwrap_or(usize::MAX);
                let Body::Symbols {
                    segments,
                    roots,
                    hints,
                } = &e.body
                else {
                    break;
                };
                let (Some(symbols), Some(path)) =
                    (segments.get(index), prove_segment_root(roots, index))
                else {
                    continue;
                };
                let cutter = Cutter::new(symbols, &path, hints.get(index));
                for share in shares {
                    let Ok(batches) = cutter.cut(&share) else {
                        continue;
                    };
                    out.extend(batches.into_iter().map(|items| Push {
                        upload: *upload,
                        holder: share.holder,
                        object: key,
                        segment,
                        items,
                    }));
                }
            }
        }
        out
    }

    /// The segments of stored objects to code and send now: a few of each
    /// object, so no object waits for a longer one.
    pub fn due_segments(&mut self, registry: &BudRegistry, now_sec: u64) -> Vec<SegmentJob> {
        self.purge_expired(registry, now_sec);
        let Some(dir) = self.spool.clone() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (upload, e) in &mut self.entries {
            let Body::Stored(object) = &e.body else {
                continue;
            };
            let object = Arc::clone(object);
            let Some(key) = e.due_under(upload, registry, now_sec) else {
                continue;
            };
            for segment in e.round() {
                let Some(shares) = e.take_waiting(&key, segment, registry, now_sec) else {
                    break;
                };
                e.cursor = segment.saturating_add(1);
                if !shares.is_empty() {
                    out.push(SegmentJob {
                        dir: dir.clone(),
                        upload: *upload,
                        key,
                        object: Arc::clone(&object),
                        segment,
                        shares,
                    });
                }
            }
        }
        out
    }

    /// The outcome of one push: `Ok(symbols)` the holder took, or a failure
    /// that hands the whole share back for the next round.
    pub fn report(&mut self, push: &Push, outcome: Result<usize, String>, now_sec: u64) {
        let Some(e) = self.entries.get_mut(&push.upload) else {
            return;
        };
        // Sent for a registration the shares no longer go to.
        if e.target != Some(push.object) {
            return;
        }
        let Some(slot) = e.shares.get_mut(&(push.segment, push.holder)) else {
            return;
        };
        match outcome {
            Ok(count) if slot.0 == ShareState::Sending => {
                e.delivered_symbols = e.delivered_symbols.saturating_add(count as u64);
                slot.1 = slot.1.saturating_sub(1);
                if slot.1 == 0 {
                    slot.0 = ShareState::Delivered;
                    e.moved_at = now_sec;
                }
            }
            Ok(_) => {}
            Err(_) => *slot = (ShareState::Waiting, 0),
        }
        e.settle(push.segment, now_sec);
    }

    /// A stored object that does not code any more: nothing of it is sent
    /// again, and its status says why.
    pub fn fail(&mut self, upload: &UploadKey, reason: String, now_sec: u64) {
        if let Some(e) = self.entries.get_mut(upload) {
            // Its status names it to who asks for it; a log names no object,
            // for this one may be sealed.
            tracing::error!("an upload is not delivered: {reason}");
            e.failed = Some(reason);
            e.delivered_at = Some(now_sec);
        }
    }

    /// `bud_storageUploadStatus`: where an object's delivery stands, for the
    /// upload of `account`, or without one for whichever got furthest.
    #[must_use]
    pub fn status(
        &self,
        object: &ObjectKey,
        account: Option<&Address>,
        registry: &BudRegistry,
    ) -> Value {
        let found = self
            .entries
            .range((*object, [0u8; 32])..=(*object, [0xff; 32]))
            .filter(|((_, by), _)| account.is_none_or(|a| a == by))
            .max_by_key(|(_, e)| (e.delivered_at.is_some(), e.settled, e.shares.len()));
        let Some((upload, e)) = found else {
            return json!({ "object": hex::encode(object), "delivery": "unknown" });
        };
        let delivered = e
            .shares
            .values()
            .filter(|s| s.0 == ShareState::Delivered)
            .count()
            .saturating_add(e.settled);
        let stage = if e.failed.is_some() {
            "failed"
        } else if e.delivered_at.is_some() {
            "delivered"
        } else if e.own_registration(upload, registry).is_none() && e.target.is_none() {
            "awaiting_registration"
        } else if e.shares.is_empty() && e.settled == 0 {
            "awaiting_placement"
        } else {
            "pending"
        };
        json!({
            "object": hex::encode(object),
            "delivery": stage,
            // The key the shares go to: another account that registered the
            // same record first holds the commitment itself.
            "registered_as": e.target.map(hex::encode),
            "shares_total": e.shares.len().saturating_add(e.settled),
            "shares_delivered": delivered,
            "symbols_delivered": e.delivered_symbols,
            "reason": e.failed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::params::BudParams;
    use crate::bud::pipeline::committed_symbols;
    use crate::bud::symbol_protocol::BudSymbolStore;
    use crate::bud::upload::UploadSessionManager;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    fn finished(content: &[u8], reg: &BudRegistry) -> FinishedUploadSession {
        finished_by([2; 32], content, reg)
    }

    fn finished_by(account: Address, content: &[u8], reg: &BudRegistry) -> FinishedUploadSession {
        let mut mgr = UploadSessionManager::new(BudLimits::default());
        let sid = mgr
            .open_session((account, [3; 16]), content.len() as u64, 0, 20, false, 500)
            .unwrap();
        mgr.append_chunk(sid, content, 501).unwrap();
        let done = mgr.finish_session(sid, &SMALL, reg, 502).unwrap();
        assert!(!done.segments.is_empty());
        assert_eq!(
            done.record.symbols_per_segment,
            committed_symbols(&SMALL, &BudParams::default()).unwrap()
        );
        done
    }

    fn content(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 % 251) as u8).collect()
    }

    #[test]
    fn an_upload_finish_before_registration_delivers_nothing() {
        let reg = BudRegistry::with_full_custodians(4);
        let done = finished(&content(4000), &reg);
        let key = done.record.commitment;
        let mut queue = DeliveryQueue::default();
        queue.enqueue(done, 502).unwrap();
        assert!(queue.due(&reg, 503).is_empty());
        assert_eq!(
            queue.status(&key, None, &reg)["delivery"],
            "awaiting_registration"
        );
        // Unregistered past the wait, it is dropped and its bytes freed.
        assert!(queue.due(&reg, 502 + REGISTRATION_WAIT_SECS + 1).is_empty());
        assert_eq!(queue.bytes(), 0);
        assert_eq!(queue.status(&key, None, &reg)["delivery"], "unknown");
    }

    #[test]
    fn a_gateway_upload_reaches_every_first_holder() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let done = finished(&content(9000), &reg);
        let key = done.record.commitment;
        let record = done.record.clone();
        let mut queue = DeliveryQueue::default();
        queue.enqueue(done, 502).unwrap();
        assert!(reg.register_object([2; 32], record, 0, 20).is_ok());
        assert!(queue.due(&reg, 503).is_empty(), "no placement drawn yet");
        assert_eq!(
            queue.status(&key, None, &reg)["delivery"],
            "awaiting_placement"
        );
        reg.place_pending(0);
        let pushes = queue.due(&reg, 504);
        assert!(!pushes.is_empty());
        assert!(
            queue.due(&reg, 505).is_empty(),
            "a share is handed out once"
        );
        // Every holder of every segment of the placement gets its share, and
        // every pushed item verifies as the holder verifies it.
        let segments = reg
            .object(&key)
            .unwrap()
            .record
            .object_len
            .div_ceil(SMALL.segment_bytes());
        let mut expected = std::collections::BTreeSet::new();
        for segment in 0..segments {
            for share in
                shares_from_answer(segment, &reg.query_json(&BudQuery::Segment(key, segment)))
            {
                expected.insert((segment, share.holder));
            }
        }
        let reached: std::collections::BTreeSet<(u64, Address)> =
            pushes.iter().map(|p| (p.segment, p.holder)).collect();
        assert_eq!(reached, expected);
        let mut store = BudSymbolStore::default();
        for push in &pushes {
            let taken = store
                .insert_verified(&reg, &push.holder, &key, push.segment, &push.items)
                .unwrap();
            queue.report(push, Ok(taken.len()), 506);
        }
        let status = queue.status(&key, None, &reg);
        assert_eq!(status["delivery"], "delivered");
        assert_eq!(status["shares_delivered"], expected.len());
        assert_eq!(queue.bytes(), 0, "a delivered object's symbols are wiped");
    }

    /// The registration names no secret: who sees it may write the same one
    /// first and own the commitment. The shares go to the uploader's.
    #[test]
    fn the_shares_go_to_the_uploaders_registration_not_to_a_front_runners() {
        const UPLOADER: Address = [2; 32];
        const FIRST: Address = [7; 32];
        let mut reg = BudRegistry::with_full_custodians(4);
        let done = finished(&content(3000), &reg);
        let key = done.record.commitment;
        let record = done.record.clone();
        let mut queue = DeliveryQueue::default();
        // The front runner uploads the same content through this gateway too.
        queue
            .enqueue(finished_by(FIRST, &content(3000), &reg), 501)
            .unwrap();
        queue.enqueue(done, 502).unwrap();
        assert_eq!(queue.pending(), 2);
        assert!(reg.register_object(FIRST, record.clone(), 0, 20).is_ok());
        reg.place_pending(0);
        let for_uploader = |pushes: &[Push]| -> Vec<Push> {
            pushes
                .iter()
                .filter(|p| p.upload.1 == UPLOADER)
                .cloned()
                .collect()
        };
        assert!(for_uploader(&queue.due(&reg, 503)).is_empty());
        assert!(reg.register_object(UPLOADER, record, 0, 20).is_ok());
        reg.place_pending(0);
        let scoped = BudRegistry::claimant_scoped_key(&key, &UPLOADER);
        let pushes = for_uploader(&queue.due(&reg, 504));
        assert!(!pushes.is_empty() && pushes.iter().all(|p| p.object == scoped));
        let mut store = BudSymbolStore::default();
        for push in &pushes {
            let taken = store
                .insert_verified(&reg, &push.holder, &push.object, push.segment, &push.items)
                .unwrap();
            queue.report(push, Ok(taken.len()), 505);
        }
        let status = queue.status(&key, Some(&UPLOADER), &reg);
        assert_eq!(status["delivery"], "delivered");
        assert_eq!(status["registered_as"], hex::encode(scoped));
        assert_eq!(
            queue.status(&key, Some(&FIRST), &reg)["delivery"],
            "pending"
        );
        assert_eq!(
            queue.status(&key, Some(&[9; 32]), &reg)["delivery"],
            "unknown"
        );
    }

    /// The session's account is a claim. When only another account registers
    /// the record, its registration is served after a short wait, and what
    /// was sent there counts for nothing once the uploader's own appears.
    #[test]
    fn a_registration_by_another_account_is_served_only_after_a_wait() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let done = finished(&content(3000), &reg);
        let key = done.record.commitment;
        let record = done.record.clone();
        let mut queue = DeliveryQueue::default();
        queue.enqueue(done, 502).unwrap();
        assert!(reg.register_object([7; 32], record.clone(), 0, 20).is_ok());
        reg.place_pending(0);
        assert!(queue.due(&reg, 503).is_empty());
        assert!(queue.due(&reg, 502 + FOREIGN_WAIT_SECS).is_empty());
        let foreign = queue.due(&reg, 503 + FOREIGN_WAIT_SECS);
        assert!(!foreign.is_empty() && foreign.iter().all(|p| p.object == key));
        assert!(reg.register_object([2; 32], record, 0, 20).is_ok());
        reg.place_pending(0);
        let own = queue.due(&reg, 504 + FOREIGN_WAIT_SECS);
        let scoped = BudRegistry::claimant_scoped_key(&key, &[2; 32]);
        assert!(!own.is_empty() && own.iter().all(|p| p.object == scoped));
        for push in &foreign {
            queue.report(push, Ok(push.items.len()), 505 + FOREIGN_WAIT_SECS);
        }
        assert_eq!(queue.status(&key, None, &reg)["shares_delivered"], 0);
        assert!(queue.bytes() > 0);
    }

    #[test]
    fn a_failed_push_is_sent_again() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let done = finished(&content(3000), &reg);
        let record = done.record.clone();
        let mut queue = DeliveryQueue::default();
        queue.enqueue(done, 502).unwrap();
        assert!(reg.register_object([2; 32], record, 0, 20).is_ok());
        reg.place_pending(0);
        let first = queue.due(&reg, 503);
        let failed = first.first().unwrap().clone();
        queue.report(&failed, Err(String::from("no route")), 504);
        let again = queue.due(&reg, 505);
        assert!(again
            .iter()
            .any(|p| p.holder == failed.holder && p.segment == failed.segment));
    }

    #[test]
    fn a_full_delivery_queue_refuses_new_sessions() {
        let reg = BudRegistry::with_full_custodians(4);
        let mut queue = DeliveryQueue::default();
        for i in 0..MAX_QUEUED_OBJECTS {
            assert!(queue.has_room());
            let mut bytes = content(600);
            bytes[0] = u8::try_from(i).unwrap();
            queue.enqueue(finished(&bytes, &reg), 502).unwrap();
        }
        assert!(!queue.has_room());
        let mut bytes = content(600);
        bytes[0] = 0xEE;
        assert_eq!(
            queue.enqueue(finished(&bytes, &reg), 502),
            Err(DeliveryError::Full)
        );
    }

    /// Another record under the same commitment is not this object's
    /// registration, and a holder that never answers does not keep the
    /// symbols for ever: either would fill the queue for good.
    #[test]
    fn neither_a_foreign_record_nor_a_silent_holder_keeps_an_object_queued() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let done = finished(&content(3000), &reg);
        let key = done.record.commitment;
        let mut other = done.record.clone();
        other.segments_root = [9; 32];
        let mut queue = DeliveryQueue::default();
        queue.enqueue(done, 502).unwrap();
        assert!(reg.register_object([7; 32], other, 0, 20).is_ok());
        reg.place_pending(0);
        assert!(queue.due(&reg, 503).is_empty());
        assert_eq!(
            queue.status(&key, None, &reg)["delivery"],
            "awaiting_registration"
        );
        queue.purge_expired(&reg, 502 + REGISTRATION_WAIT_SECS + 1);
        assert_eq!((queue.pending(), queue.bytes()), (0, 0));

        let mut reg = BudRegistry::with_full_custodians(4);
        let done = finished(&content(3000), &reg);
        let record = done.record.clone();
        queue.enqueue(done, 502).unwrap();
        assert!(reg.register_object([2; 32], record, 0, 20).is_ok());
        reg.place_pending(0);
        assert!(!queue.due(&reg, 503).is_empty());
        queue.purge_expired(&reg, 502 + DELIVERY_WAIT_SECS);
        assert_eq!(queue.pending(), 1);
        queue.purge_expired(&reg, 502 + DELIVERY_WAIT_SECS + 1);
        assert_eq!((queue.pending(), queue.bytes()), (0, 0));
    }

    /// The last share owed to a holder the placement no longer names does
    /// not hold the delivery open.
    #[test]
    fn a_replaced_holder_is_owed_nothing() {
        let mut reg = BudRegistry::with_full_custodians(4);
        let done = finished(&content(3000), &reg);
        let record = done.record.clone();
        let key = record.commitment;
        let mut queue = DeliveryQueue::default();
        queue.enqueue(done, 502).unwrap();
        assert!(reg.register_object([2; 32], record, 0, 20).is_ok());
        reg.place_pending(0);
        let pushes = queue.due(&reg, 503);
        // One share more, owed to a holder that left since it was drawn.
        let entry = queue.entries.get_mut(&(key, [2; 32])).unwrap();
        entry
            .shares
            .insert((0, [0xEE; 32]), (ShareState::Waiting, 0));
        for push in &pushes {
            queue.report(push, Ok(push.items.len()), 504);
        }
        assert_eq!(queue.status(&key, None, &reg)["delivery"], "pending");
        assert!(queue.due(&reg, 505).is_empty());
        assert_eq!(queue.status(&key, None, &reg)["delivery"], "delivered");
        assert_eq!(queue.bytes(), 0);
    }
}
