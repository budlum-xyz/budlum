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
    let mut holders = snapshot().holders().to_vec();
    holders.push(Holder {
        address: [20; 32],
        class: Class::Full,
        quota_bytes: 1 << 40,
        domain: 9,
    });
    Directory::new(holders)
}

struct Run {
    reg: BudRegistry,
    up: PreparedUpload,
    key: ObjectKey,
    placed_at: u64,
}

/// An object placed at its seed epoch on the seven-holder snapshot, every
/// holder acknowledged, and every acknowledged Full holder audited each
/// epoch.
fn placed_object() -> Run {
    let mut params = BudParams::default();
    params.audit.full_ppm = 1_000_000;
    let mut reg = BudRegistry::default();
    reg.set_params(params);
    reg.set_directory(snapshot());
    let space = committed_symbols(&P, reg.params()).unwrap();
    let up = prepare_public_upload(
        &b"custody acceptance payload ".repeat(20),
        &P,
        &BudLimits::default(),
        space,
    )
    .unwrap();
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
        up,
        key,
        placed_at,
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
    /// newcomer.
    fn step(&mut self, epoch: u64) {
        let seed = [u8::try_from(epoch % 251).unwrap(); 32];
        self.reg.begin_epoch(epoch, seed, with_newcomer());
    }

    fn proof_for(&self, audit: &crate::bud::custody::Audit) -> crate::bud::custody::CustodyProof {
        let seg = usize::try_from(audit.segment).unwrap();
        let leaves: Vec<(u32, [u8; 32])> = self.up.segments[seg]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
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
