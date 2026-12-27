//! Acceptance runs of the custody model, on the testnet's 150-second epochs:
//! an absence is measured in wall-clock time, a loss is final only after the
//! unseen time, a holder that comes back before its replacement acknowledges
//! takes its shares back, and any `f` holders of a segment can disappear
//! without the object becoming unreadable.

use std::collections::BTreeSet;

use crate::bud::custody::{prove, symbol_leaf};
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::params::BudParams;
use crate::bud::pipeline::{
    committed_symbols, prepare_public_upload, verify_object_symbols, view_public, PreparedUpload,
};
use crate::bud::placement::{Class, Directory, Holder};
use crate::bud::registry::{Address, BudRegistry, ObjectKey, Registered, ShareHealth};

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};

/// Seven Full custodians placed the object; `[20; 32]` joined afterwards
/// and is where a lost share can go.
fn snapshot() -> Directory {
    Directory::new(
        (0..7u8)
            .map(|i| Holder {
                address: [10 + i; 32],
                class: Class::Full,
                quota_bytes: 1 << 40,
                domain: u32::from(i),
            })
            .collect(),
    )
}

fn with_newcomer() -> Directory {
    with_newcomers(1)
}

/// The snapshot and `n` newcomers, `[20; 32]` first.
fn with_newcomers(n: u8) -> Directory {
    let mut holders = snapshot().holders().to_vec();
    holders.extend((0..n).map(|i| Holder {
        address: [20 + i; 32],
        class: Class::Full,
        quota_bytes: 1 << 40,
        domain: 9 + u32::from(i),
    }));
    Directory::new(holders)
}

/// The leaves of one segment, with their symbol ids.
type Leaves = std::rc::Rc<Vec<(u32, [u8; 32])>>;

struct Run {
    reg: BudRegistry,
    /// The leaves of the segments proved so far: a holder hashes its share
    /// once, not at every audit.
    leaves: std::cell::RefCell<std::collections::BTreeMap<usize, Leaves>>,
    up: PreparedUpload,
    key: ObjectKey,
    placed_at: u64,
    /// The directory every epoch boundary installs.
    joined: Directory,
}

/// An object placed at its seed epoch on the seven-holder snapshot, every
/// holder acknowledged, and every acknowledged Full holder audited each
/// epoch.
fn placed_object() -> Run {
    let space = committed_symbols(&P, &BudParams::default()).unwrap();
    let up = prepare_public_upload(
        &b"custody acceptance payload ".repeat(20),
        &P,
        &BudLimits::default(),
        space,
    )
    .unwrap();
    place(up)
}

/// `up` registered, placed at its seed epoch on the seven-holder snapshot,
/// every holder acknowledged, every acknowledged Full holder audited each
/// epoch.
fn place(up: PreparedUpload) -> Run {
    let mut params = BudParams::default();
    params.audit.full_ppm = 1_000_000;
    let mut reg = BudRegistry::default();
    reg.set_params(params);
    reg.set_directory(snapshot());
    let Registered::New(key) = reg
        .register_object([1; 32], up.record.clone(), 0, 100_000)
        .unwrap()
    else {
        panic!("a new object");
    };
    let placed_at = reg.place_pending(0);
    reg.ack_all(&key);
    Run {
        reg,
        leaves: std::cell::RefCell::default(),
        up,
        key,
        placed_at,
        joined: with_newcomer(),
    }
}

impl Run {
    fn holders(&self) -> Vec<Address> {
        self.reg
            .object_view(&self.key)
            .unwrap()
            .first_holders()
            .into_iter()
            .collect()
    }

    /// The epoch boundary of `epoch`, under the directory that includes the
    /// newcomers.
    fn step(&mut self, epoch: u64) {
        let seed = [u8::try_from(epoch % 251).unwrap(); 32];
        self.reg.begin_epoch(epoch, seed, seed, self.joined.clone());
    }

    /// Every renewal holder of the object outside `away` acknowledges.
    /// Returns who did.
    fn ack_renewals(&mut self, away: &[Address]) -> BTreeSet<Address> {
        let renewal_holders: BTreeSet<Address> = self
            .reg
            .object_view(&self.key)
            .unwrap()
            .custody
            .renewals
            .iter()
            .map(|r| r.share.validator)
            .filter(|h| !away.contains(h))
            .collect();
        for holder in &renewal_holders {
            self.reg.ack(&self.key, holder).unwrap();
        }
        renewal_holders
    }

    fn proof_for(&self, audit: &crate::bud::custody::Audit) -> crate::bud::custody::CustodyProof {
        let seg = usize::try_from(audit.segment).unwrap();
        let leaves = self
            .leaves
            .borrow_mut()
            .entry(seg)
            .or_insert_with(|| {
                self.up.segments[seg]
                    .iter()
                    .map(|s| (s.esi, symbol_leaf(&s.data)))
                    .collect::<Vec<_>>()
                    .into()
            })
            .clone();
        let pos = usize::try_from(audit.position).unwrap();
        let sub = usize::try_from(audit.sub_block).unwrap();
        prove(
            audit.segment,
            &leaves,
            pos,
            &self.up.segments[seg][pos].data,
            sub,
        )
        .unwrap()
        .with_segment_path(self.up.segment_path(audit.segment).unwrap())
    }

    /// `holder` answers every audit it has open.
    fn answer(&mut self, holder: &Address, epoch: u64) {
        let proofs: Vec<_> = self
            .reg
            .open_audits_for(holder)
            .into_iter()
            .map(|(key, audit, _)| (key, self.proof_for(&audit)))
            .collect();
        if !proofs.is_empty() {
            self.reg.submit_proofs(holder, &proofs, epoch).unwrap();
        }
    }

    /// Run the epochs `from..=to`, every holder but `away` answering.
    fn run(&mut self, from: u64, to: u64, away: &Address) {
        for epoch in from..=to {
            self.step(epoch);
            for h in self.holders() {
                if h != *away {
                    self.answer(&h, epoch);
                }
            }
        }
    }

    /// Run the epochs `from..=to`, every holder outside `away` answering,
    /// the renewal holders included.
    fn run_without(&mut self, from: u64, to: u64, away: &[Address]) {
        for epoch in from..=to {
            self.step(epoch);
            let mut answering: BTreeSet<Address> = self.holders().into_iter().collect();
            if let Some(view) = self.reg.object_view(&self.key) {
                answering.extend(view.custody.renewals.iter().map(|r| r.share.validator));
            }
            for h in answering {
                if !away.contains(&h) {
                    self.answer(&h, epoch);
                }
            }
        }
    }

    /// Run the epochs `from..=to` as [`Self::run_without`] does, every
    /// renewal holder outside `away` also acknowledging its renewals as
    /// they come: a holder present on the network takes its repair when it
    /// is assigned.
    fn run_acking(&mut self, from: u64, to: u64, away: &[Address]) {
        for epoch in from..=to {
            self.run_without(epoch, epoch, away);
            self.ack_renewals(away);
        }
    }

    fn health(&self, holder: &Address) -> ShareHealth {
        self.reg.object_view(&self.key).unwrap().health(holder)
    }
}

fn epochs(secs: u64) -> u64 {
    BudParams::default().epochs_for(secs)
}

#[test]
fn half_an_hour_offline_loses_nothing() {
    let mut run = placed_object();
    let away = run.holders()[0];
    let start = run.placed_at + 1;
    let back = start + epochs(30 * 60);
    run.run(start, back, &away);
    // Back within its answer window: it answers, and nothing was renewed.
    run.answer(&away, back);
    assert_eq!(run.health(&away), ShareHealth::Healthy);
    assert!(run.reg.repairs_due(&run.key).is_empty());
    assert_eq!(run.reg.total_segments_at_risk(), 0);
}

#[test]
fn a_day_unseen_is_a_loss_and_the_repair_starts() {
    let mut run = placed_object();
    let away = run.holders()[0];
    let start = run.placed_at + 1;
    // Missing the answer window only makes the holder suspect.
    let window_closed = start + epochs(2 * 3600) + 1;
    run.run(start, window_closed, &away);
    assert_eq!(run.health(&away), ShareHealth::Suspect);
    assert!(run.reg.repairs_due(&run.key).is_empty());
    // Twenty-five hours away: the loss is final and each of its shares has
    // a renewal on the newcomer, with fresh symbols.
    let gone = start + epochs(25 * 3600);
    run.run(window_closed + 1, gone, &away);
    assert_eq!(run.health(&away), ShareHealth::Lost);
    let due = run.reg.repairs_due(&run.key);
    assert!(!due.is_empty(), "the repair starts at the loss");
    let view = run.reg.object_view(&run.key).unwrap();
    let renewals = run.reg.renewals_for(&[20; 32]);
    assert_eq!(
        renewals.len(),
        due.len(),
        "one renewal per segment, on the newcomer"
    );
    for (key, r) in renewals {
        assert_eq!(key, run.key);
        assert_eq!(r.replaces, away);
        assert!(!r.acked);
        let first_end = view.first_placement(r.segment).unwrap().end_esi();
        assert!(
            r.share.first_esi >= first_end,
            "a renewal takes fresh symbols"
        );
    }
}

#[test]
fn a_holder_back_before_its_replacement_acknowledges_reclaims() {
    let mut run = placed_object();
    let away = run.holders()[0];
    let start = run.placed_at + 1;
    let gone = start + epochs(25 * 3600);
    run.run(start, gone, &away);
    assert_eq!(run.health(&away), ShareHealth::Lost);
    assert!(!run.reg.repairs_due(&run.key).is_empty());

    // It answers this epoch's reclaim challenges over its shares.
    let challenges = run.reg.reclaim_challenges(&run.key, &away);
    assert!(!challenges.is_empty());
    let proofs: Vec<_> = challenges.iter().map(|c| run.proof_for(c)).collect();
    let restored = run.reg.reclaim(&away, &run.key, &proofs).unwrap();
    assert!(restored > 0);
    assert_eq!(run.health(&away), ShareHealth::Healthy);
    assert!(
        run.reg.repairs_due(&run.key).is_empty(),
        "the unacknowledged renewals are dropped"
    );

    // A wrong answer would not have done it.
    let mut lost_again = placed_object();
    let away2 = lost_again.holders()[0];
    let start2 = lost_again.placed_at + 1;
    lost_again.run(start2, start2 + epochs(25 * 3600), &away2);
    let mut bad: Vec<_> = lost_again
        .reg
        .reclaim_challenges(&lost_again.key, &away2)
        .iter()
        .map(|c| lost_again.proof_for(c))
        .collect();
    bad[0].bytes[0] ^= 0xFF;
    assert!(lost_again
        .reg
        .reclaim(&away2, &lost_again.key, &bad)
        .is_err());
    assert_eq!(lost_again.health(&away2), ShareHealth::Lost);
}

#[test]
fn any_f_holders_can_disappear_and_the_object_still_decodes() {
    let run = placed_object();
    let view = run.reg.object_view(&run.key).unwrap();
    let holders = run.holders();
    let placement = view.first_placement(0).unwrap();
    let f = usize::try_from(placement.faults).unwrap();
    assert_eq!(holders.len(), 7);
    assert_eq!(f, 2);
    let payload = b"custody acceptance payload ".repeat(20);
    // Every set of f holders, removed.
    for a in 0..holders.len() {
        for b in a + 1..holders.len() {
            let gone: BTreeSet<Address> = [holders[a], holders[b]].into_iter().collect();
            let mut symbols = Vec::new();
            for seg in 0..view.segments() {
                for live in view.live_shares(seg) {
                    if gone.contains(&live.share.validator) {
                        continue;
                    }
                    let start = live.share.first_esi as usize;
                    let end = start + live.share.symbols as usize;
                    symbols.extend(
                        run.up.segments[usize::try_from(seg).unwrap()][start..end]
                            .iter()
                            .cloned(),
                    );
                }
            }
            let verified = verify_object_symbols(&run.up.record, symbols).unwrap();
            assert_eq!(
                view_public(&run.up.record, verified).unwrap(),
                payload,
                "without {a} and {b}"
            );
        }
    }
}

#[test]
fn every_node_draws_the_same_placement() {
    let a = placed_object();
    let b = placed_object();
    assert_eq!(a.reg.shares_of(&a.key), b.reg.shares_of(&b.key));
    assert_eq!(a.reg.state_root(), b.reg.state_root());
}

/// Bytes no codec shortens: an xorshift stream, so the object keeps its
/// real size on the wire.
fn incompressible(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[3]
        })
        .collect()
}

/// The real size on the network profile: an object of 64 MiB and one byte,
/// public and sealed, is placed on seven holders and audited; `f` holders
/// stay away for a day, the loss is final, each repair takes fresh symbols
/// on a newcomer and is acknowledged, and the content reads back byte for
/// byte from the survivors and the repairs alone.
#[test]
#[ignore = "real size: the bud-real-size CI job runs it in release on every change"]
fn real_size_an_object_of_64_mib_and_one_byte_survives_f_losses_through_repair() {
    let content = incompressible(64 * 1024 * 1024 + 1);
    survives_f_losses_through_repair(&content, &Profile::P0);
}

/// The same run on a small profile, so every change runs it: an object of
/// several segments and a short last one, public and sealed.
#[test]
fn a_multi_segment_object_survives_f_losses_through_repair() {
    let segment = usize::try_from(P.segment_bytes()).unwrap();
    let content = incompressible(5 * segment + segment / 3 + 1);
    survives_f_losses_through_repair(&content, &P);
}

fn survives_f_losses_through_repair(content: &[u8], profile: &Profile) {
    use crate::bud::content_id::ContentKey;
    use crate::bud::pipeline::{prepare_sealed_upload, view_sealed};

    let limits = BudLimits::default();
    let space = committed_symbols(profile, &BudParams::default()).unwrap();
    let content_key = ContentKey([0x5C; 32]);
    let public = prepare_public_upload(content, profile, &limits, space).unwrap();
    let sealed =
        prepare_sealed_upload(content, &content_key, [0xA7; 32], profile, &limits, space).unwrap();
    for (up, key) in [(public, None), (sealed, Some(&content_key))] {
        assert!(up.record.object_len >= u64::try_from(content.len()).unwrap());
        let mut run = place(up);
        let view = run.reg.object_view(&run.key).unwrap();
        let segments = usize::try_from(view.segments()).unwrap();
        assert!(segments > 1, "the object spans segments");
        let holders = run.holders();
        assert_eq!(holders.len(), 7);
        let f = usize::try_from(view.first_placement(0).unwrap().faults).unwrap();
        assert_eq!(f, 2);
        let away: Vec<Address> = holders.iter().take(f).copied().collect();

        // A day and an hour unseen: both losses are final. One newcomer
        // can take one share of a segment: the first loss is repaired on
        // it and the holder is gone from the object; the second loss has no
        // validator in good standing to go to, so its repair waits on the
        // gone holder and every segment stays at risk.
        let start = run.placed_at + 1;
        let gone = start + epochs(25 * 3600);
        run.run_acking(start, gone, &away);
        assert_eq!(run.health(&away[0]), ShareHealth::Gone);
        assert_eq!(run.health(&away[1]), ShareHealth::Lost);
        let renewal_holders = run.ack_renewals(&away);
        assert_eq!(
            renewal_holders,
            BTreeSet::from([[20; 32]]),
            "the first repair is placed on the newcomer"
        );
        assert_eq!(run.reg.repairs_due(&run.key).len(), segments);
        assert_eq!(
            run.reg.segments_at_risk(&run.key),
            segments,
            "a loss no present holder took stays at risk"
        );

        // A second holder joins: the waiting repair moves to it at once,
        // past its deadline, and it acknowledges.
        run.joined = with_newcomers(2);
        run.run_acking(gone + 1, gone + 1, &away);
        let renewal_holders = run.ack_renewals(&away);
        assert_eq!(renewal_holders, BTreeSet::from([[20; 32], [21; 32]]));
        assert!(run.reg.repairs_due(&run.key).is_empty());
        assert_eq!(run.reg.segments_at_risk(&run.key), 0);
        for holder in &away {
            assert_eq!(run.health(holder), ShareHealth::Gone);
        }

        // Read back from the live shares only: the lost holders are gone.
        let view = run.reg.object_view(&run.key).unwrap();
        let mut symbols = Vec::new();
        let mut repaired = 0usize;
        for seg in 0..view.segments() {
            for live in view.live_shares(seg) {
                assert!(!away.contains(&live.share.validator));
                let start = usize::try_from(live.share.first_esi).unwrap();
                let end = start + usize::try_from(live.share.symbols).unwrap();
                if live.renewal.is_some() {
                    repaired += end - start;
                }
                symbols.extend(
                    run.up.segments[usize::try_from(seg).unwrap()][start..end]
                        .iter()
                        .cloned(),
                );
            }
        }
        assert!(repaired > 0, "the repair carries symbols of its own");
        let verified = verify_object_symbols(&run.up.record, symbols).unwrap();
        let read = match key {
            None => view_public(&run.up.record, verified).unwrap(),
            Some(key) => view_sealed(&run.up.record, key, verified).unwrap(),
        };
        assert!(read == content, "the content reads back byte for byte");
    }
}

/// A holder lost on an object takes none of its renewals while it is
/// flagged: one of its shares replaced in a segment leaves it no live share
/// there, and the next loss in that segment must still go elsewhere.
#[test]
fn a_holder_lost_on_an_object_takes_none_of_its_renewals() {
    let segment = usize::try_from(P.segment_bytes()).unwrap();
    let content = incompressible(5 * segment + 1);
    let space = committed_symbols(&P, &BudParams::default()).unwrap();
    let up = prepare_public_upload(&content, &P, &BudLimits::default(), space).unwrap();
    let mut run = place(up);
    run.joined = with_newcomers(2);
    let lost = [10; 32];
    let start = run.placed_at + 1;
    let gone = start + epochs(25 * 3600);
    run.run_without(start, gone, &[lost]);
    assert_eq!(run.health(&lost), ShareHealth::Lost);

    // Only `[20; 32]` acknowledges: the lost holder is replaced in its
    // segments and still holds the ones renewed on `[21; 32]`.
    run.reg.ack(&run.key, &[20; 32]).unwrap();
    let view = run.reg.object_view(&run.key).unwrap();
    let replaced: Vec<u64> = view
        .custody
        .renewals
        .iter()
        .filter(|r| r.acked && r.replaces == lost)
        .map(|r| r.segment)
        .collect();
    assert!(!replaced.is_empty());
    assert!(
        view.custody.renewals.iter().any(|r| !r.acked),
        "the lost holder still holds a share"
    );
    assert_eq!(run.health(&lost), ShareHealth::Lost);

    // A holder releases its share in every segment the lost holder left:
    // each renewal goes to a validator in good standing.
    let before = view.custody.renewals.len();
    for seg in &replaced {
        run.reg
            .release_shares(&[11; 32], &run.key, Some(*seg), 0, gone + 1)
            .unwrap();
    }
    let view = run.reg.object_view(&run.key).unwrap();
    let fresh = &view.custody.renewals[before..];
    assert_eq!(fresh.len(), replaced.len());
    for r in fresh {
        assert_ne!(r.share.validator, lost, "segment {}", r.segment);
    }
}

/// A holder that gives a share up again and again, or goes and comes back,
/// spends the segment's repair symbols once.
#[test]
fn a_holder_spends_the_symbols_of_a_segment_once() {
    let content = incompressible(500);
    let space = committed_symbols(&P, &BudParams::default()).unwrap();
    let up = prepare_public_upload(&content, &P, &BudLimits::default(), space).unwrap();
    let mut run = place(up);
    run.joined = with_newcomers(3);
    let holder = [10; 32];
    let epoch = run.placed_at + 1;
    run.run_without(epoch, epoch, &[]);
    let custody = |run: &Run| run.reg.object_view(&run.key).unwrap().custody.clone();
    for _ in 0..5 {
        run.reg
            .release_shares(&holder, &run.key, Some(0), 0, epoch)
            .unwrap();
    }
    let once = custody(&run);
    assert_eq!(once.renewals.len(), 1);
    // Giving up everything afterwards still marks it as gone from here.
    run.reg
        .release_shares(&holder, &run.key, None, 0, epoch)
        .unwrap();
    assert_eq!(run.health(&holder), ShareHealth::Lost);
    assert_eq!(custody(&run).renewals.len(), 1);
    for _ in 0..5 {
        let challenges = run.reg.reclaim_challenges(&run.key, &holder);
        let proofs: Vec<_> = challenges.iter().map(|c| run.proof_for(c)).collect();
        run.reg.reclaim(&holder, &run.key, &proofs).unwrap();
        assert!(custody(&run).renewals.is_empty());
        run.reg
            .release_shares(&holder, &run.key, None, 0, epoch)
            .unwrap();
        assert_eq!(custody(&run).cursors, once.cursors);
    }
}

/// The repair duty, end to end below the network: the named repairer
/// gathers checked live symbols, rebuilds the new holder's share, the new
/// holder checks it against the chain and acknowledges it.
mod repair_duty {
    use super::*;
    use crate::bud::duty::{self, DutyAt, DutyTask, ShareStore};
    use crate::bud::holdings::Renewal;
    use crate::bud::repair::{RepairError, REPAIR_HANDOVER_BLOCKS};
    use crate::bud::symbol_protocol::{
        build_symbol_range_response_with_path, verify_item_against_entry, SymbolRangeRequest,
        VerifiedSymbolItem,
    };
    use crate::bud::tx::BudTx;
    use std::collections::BTreeMap;

    const NEWCOMER: Address = [20; 32];
    const BLOCKS_PER_EPOCH: u64 = 50;

    #[derive(Default)]
    struct Store(BTreeMap<(ObjectKey, u64, u32), VerifiedSymbolItem>);

    impl ShareStore for Store {
        fn item(&self, object: &ObjectKey, segment: u64, esi: u32) -> Option<VerifiedSymbolItem> {
            self.0.get(&(*object, segment, esi)).cloned()
        }

        fn holds_range(&self, object: &ObjectKey, segment: u64, first: u32, count: u32) -> bool {
            (first..first.saturating_add(count))
                .all(|esi| self.0.contains_key(&(*object, segment, esi)))
        }
    }

    /// The object's committed symbols `first..first + count` of `segment`,
    /// as a holder serves them.
    fn served(run: &Run, segment: u64, first: u32, count: u32) -> Vec<VerifiedSymbolItem> {
        let seg = usize::try_from(segment).unwrap();
        let leaves: Vec<(u32, [u8; 32])> = run.up.segments[seg]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let path = run.up.segment_path(segment).unwrap();
        let mut out = Vec::new();
        let mut at = first;
        while at < first + count {
            let n = (first + count - at).min(64);
            out.extend(
                build_symbol_range_response_with_path(
                    &SymbolRangeRequest {
                        object: run.key,
                        segment,
                        first_esi: at,
                        count: n,
                    },
                    &leaves,
                    &path,
                    &run.up.segments[seg],
                )
                .unwrap()
                .items,
            );
            at += n;
        }
        out
    }

    /// Everything the sources of a renewal's job serve, as the repairer
    /// gathers it.
    fn gathered(run: &Run, job: &duty::RepairJob) -> Vec<VerifiedSymbolItem> {
        job.sources
            .iter()
            .flat_map(|s| served(run, job.segment, s.first_esi, s.symbols))
            .collect()
    }

    fn at(node: Address, epoch: u64, height: u64) -> DutyAt {
        DutyAt {
            node,
            epoch,
            height,
            blocks_per_epoch: BLOCKS_PER_EPOCH,
            lane_bytes: crate::mempool::pool::DEFAULT_DUTY_BLOCK_BYTES,
            batches: 1,
        }
    }

    /// A run in which the first holder was lost and every share it had is
    /// renewed on the newcomer.
    fn lost_run() -> (Run, u64, Vec<(ObjectKey, Renewal)>) {
        let mut run = placed_object();
        let away = run.holders()[0];
        let start = run.placed_at + 1;
        let gone = start + epochs(25 * 3600);
        run.run(start, gone, &away);
        let renewals = run.reg.renewals_for(&NEWCOMER);
        assert!(!renewals.is_empty());
        (run, gone, renewals)
    }

    #[test]
    fn a_lost_share_is_rebuilt_by_the_named_repairer_and_acknowledged() {
        let (mut run, epoch, renewals) = lost_run();
        let mut newcomer = Store::default();
        for (key, renewal) in &renewals {
            let named = renewal.repairer;
            let height = renewal.assigned_epoch * BLOCKS_PER_EPOCH;
            assert_eq!(
                duty::repairer_at(&run.reg, key, renewal, &at(named, epoch, height)),
                Some(named),
                "the planner starts from the repairer the chain named"
            );
            // The named repairer's plan holds this repair; another holder's
            // does not.
            let plan = duty::plan(&run.reg, &Store::default(), &at(named, epoch, height));
            assert!(plan.tasks.contains(&DutyTask::Repair {
                object: *key,
                renewal: *renewal,
            }));
            let other = run
                .holders()
                .into_iter()
                .find(|h| *h != named && *h != renewal.replaces)
                .unwrap();
            let plan = duty::plan(&run.reg, &Store::default(), &at(other, epoch, height));
            assert!(!plan
                .tasks
                .iter()
                .any(|t| matches!(t, DutyTask::Repair { renewal: r, .. } if r == renewal)));

            let job = duty::repair_job(&run.reg, key, renewal, &named).unwrap();
            assert_eq!(job.sources[0].holder, named, "its own share is read first");
            assert!(job.sources.iter().all(|s| s.holder != NEWCOMER));
            let items = duty::rebuild_renewal(&job, &gathered(&run, &job), &mut None).unwrap();
            assert_eq!(
                items.iter().map(|i| i.symbol.esi).collect::<Vec<_>>(),
                (renewal.share.first_esi..renewal.share.first_esi + renewal.share.symbols)
                    .collect::<Vec<_>>()
            );
            // The new holder checks every symbol against the chain before
            // it keeps it.
            let view = run.reg.object_view(key).unwrap();
            for item in items {
                verify_item_against_entry(&view, &NEWCOMER, renewal.segment, &item).unwrap();
                newcomer
                    .0
                    .insert((*key, renewal.segment, item.symbol.esi), item);
            }
        }
        // It holds every renewal whole: its plan acknowledges the object and
        // the chain takes the batch.
        let height = (epoch + 1) * BLOCKS_PER_EPOCH;
        let plan = duty::plan(&run.reg, &newcomer, &at(NEWCOMER, epoch, height));
        let Some(Some(BudTx::CustodyAckBatch { objects })) = plan
            .tasks
            .iter()
            .find(|t| matches!(t, DutyTask::Ack(_)))
            .map(DutyTask::transaction)
        else {
            panic!("an acknowledgement batch, got {:?}", plan.tasks);
        };
        assert_eq!(objects, vec![run.key]);
        assert_eq!(run.reg.ack_batch(&objects, &NEWCOMER), Ok(1));
        assert!(run.reg.renewals_for(&NEWCOMER).is_empty());
        assert!(run
            .reg
            .object_view(&run.key)
            .unwrap()
            .custody
            .renewals
            .iter()
            .all(|r| r.acked));
    }

    #[test]
    fn a_repairer_that_cannot_decode_sends_nothing() {
        let (run, _, renewals) = lost_run();
        let (key, renewal) = renewals[0];
        let job = duty::repair_job(&run.reg, &key, &renewal, &renewal.repairer).unwrap();
        assert_eq!(job.name(), hex::encode(key));
        let private = duty::RepairJob {
            sealed: true,
            ..job.clone()
        };
        assert!(!private.name().contains(&hex::encode(key)));
        let all = gathered(&run, &job);
        // Too few symbols: nothing to send.
        let k = usize::try_from(job.needed_symbols()).unwrap() - 2;
        assert_eq!(
            duty::rebuild_renewal(&job, &all[..k - 1], &mut None),
            Err(RepairError::SegmentUnrecoverable)
        );
        // Altered symbols fail their check and count for nothing.
        let mut forged = all;
        for item in &mut forged {
            item.symbol.data[0] ^= 1;
        }
        assert_eq!(
            duty::rebuild_renewal(&job, &forged, &mut None),
            Err(RepairError::SegmentUnrecoverable)
        );
        // Nothing gathered at all.
        assert_eq!(
            duty::rebuild_renewal(&job, &[], &mut None),
            Err(RepairError::SegmentUnrecoverable)
        );
        // The renewal is still open for the next repairer.
        assert!(run
            .reg
            .open_renewals()
            .iter()
            .any(|(k, r)| *k == key && *r == renewal));
    }

    #[test]
    fn the_repair_duty_moves_to_the_next_holder_after_twenty_blocks() {
        let (run, epoch, renewals) = lost_run();
        let (key, renewal) = renewals[0];
        let start = renewal.assigned_epoch * BLOCKS_PER_EPOCH;
        let named = renewal.repairer;
        let repairer = |height| {
            duty::repairer_at(&run.reg, &key, &renewal, &at(named, epoch, height)).unwrap()
        };
        assert_eq!(repairer(start + REPAIR_HANDOVER_BLOCKS - 1), named);
        let next = repairer(start + REPAIR_HANDOVER_BLOCKS);
        assert_ne!(
            next, named,
            "twenty blocks without the repair move the duty"
        );
        assert_ne!(next, renewal.replaces);
        assert_ne!(next, renewal.share.validator);
        // The next holder's plan now holds the repair, the named one's not.
        let height = start + REPAIR_HANDOVER_BLOCKS;
        let holds = |node| {
            duty::plan(&run.reg, &Store::default(), &at(node, epoch, height))
                .tasks
                .contains(&DutyTask::Repair {
                    object: key,
                    renewal,
                })
        };
        assert!(holds(next));
        assert!(!holds(named));
    }
}
