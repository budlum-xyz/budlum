//! Consensus liveness (downtime) tracking and suspension.
//!
//! Absence is **never slashed**.
//! This tracker counts, per validator, the *consecutive* epochs without the
//! expected consensus participation, and when the count crosses
//! [`RegistryParams::liveness_max_missed_epochs`] the validator is
//! **suspended**: it takes no new duty and its stake is untouched. Only
//! proven double-signing and proven bad repair slash.
//! `ValidatorTx::Resume` (`bud validator resume`) lifts a suspension one epoch
//! later.
//!
//! ## Counting semantics (consecutive, not cumulative)
//! The counter is incremented for every epoch a validator misses and **reset to
//! zero the moment it participates again**. This deliberately avoids a
//! cumulative penalty, which would disproportionately punish validators for
//! scattered, transient misses (e.g. brief restarts).

use crate::core::address::Address;
use crate::registry::params::RegistryParams;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Epoch closes a resumed validator has before its absence suspends it again:
/// the one that brings it back, the epoch it waits for its lane seat in, and
/// two in which it can sign.
pub(crate) const RESUME_GRACE_EPOCHS: u64 = 4;

/// Non-slashing suspension emitted when a validator exceeds its absence window.
/// Convenience: exposed for epoch-close suspension handling.
///
/// Offline validators are suspended (no new duties, seat eligibility suspended),
/// never slashed: `stake_slashed_atoms` is structurally zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionNotice {
    pub validator: Address,
    pub window_start_epoch: u64,
    pub window_end_epoch: u64,
    pub missed_epochs: u64,
    pub stake_slashed_atoms: u64,
}

/// Per-validator consecutive-miss tracker.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LivenessTracker {
    /// Validator -> consecutive missed epochs (only present while > 0).
    missed: BTreeMap<Address, u64>,
    /// Epoch at which each validator's current miss-streak began.
    streak_start_epoch: BTreeMap<Address, u64>,
    /// Once a validator has been suspended at the current streak, we suppress
    /// re-suspending until it participates again (avoids repeated suspension
    /// every epoch while still down). Value: the epoch a resume takes effect.
    reported: BTreeMap<Address, u64>,
}

impl LivenessTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current consecutive-miss count for a validator.
    #[must_use]
    pub fn missed_count(&self, validator: &Address) -> u64 {
        self.missed.get(validator).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn tracked_validator_count(&self) -> usize {
        let mut validators = BTreeSet::new();
        validators.extend(self.missed.keys().copied());
        validators.extend(self.streak_start_epoch.keys().copied());
        validators.extend(self.reported.keys().copied());
        validators.len()
    }

    /// Whether the validator is currently suspended.
    #[must_use]
    pub fn is_suspended(&self, validator: &Address) -> bool {
        self.reported.contains_key(validator)
    }

    /// The epoch a suspended validator returns at, once it asked for that.
    #[must_use]
    pub fn resume_epoch(&self, validator: &Address) -> Option<u64> {
        self.reported
            .get(validator)
            .copied()
            .filter(|epoch| *epoch != u64::MAX)
    }

    /// `ValidatorTx::Resume`: lift the suspension one epoch later. The mobile
    /// app sends this by itself.
    ///
    /// Only an already-suspended non-zero validator may schedule a resume.
    /// Repeated calls preserve the earliest scheduled activation epoch, and
    /// `u64::MAX` is ignored so it cannot collide with the unscheduled sentinel.
    pub fn request_resume(&mut self, validator: &Address, epoch: u64) {
        if *validator == Address::zero() {
            return;
        }
        let Some(slot) = self.reported.get_mut(validator) else {
            return;
        };
        let Some(effective) = epoch.checked_add(1) else {
            return;
        };
        if effective == u64::MAX {
            return;
        }
        *slot = (*slot).min(effective);
    }

    /// Apply resumes whose epoch has come; returns the reactivated
    /// validators. The miss streak is not forgotten: only on-chain
    /// participation ends it, so nobody stays in the set by asking again and
    /// again. It is set back to [`RESUME_GRACE_EPOCHS`] below `threshold`. At
    /// the threshold, where the suspension left it, the first epoch without a
    /// signature suspended the validator again, and that one always came: the
    /// block that brings it back also closes an epoch it was away in, and its
    /// lane seat is handed over an epoch later.
    pub fn activate_due_resumes(&mut self, epoch: u64, threshold: u64) -> Vec<Address> {
        let due: Vec<Address> = self
            .reported
            .iter()
            .filter(|(_, resume)| **resume != u64::MAX && **resume <= epoch)
            .map(|(addr, _)| *addr)
            .collect();
        for addr in &due {
            self.reported.remove(addr);
            if let Some(missed) = self.missed.get_mut(addr) {
                *missed = (*missed).min(threshold.saturating_sub(RESUME_GRACE_EPOCHS));
            }
        }
        due
    }

    /// Record one epoch's worth of participation.
    ///
    /// * `epoch` - the epoch that just completed.
    /// * `expected` - validators that were expected to participate this epoch
    ///   (typically the active validator set).
    /// * `participated` - a predicate returning `true` if the given validator
    ///   showed the expected participation this epoch.
    /// * `params` - governs the threshold.
    ///
    /// Returns every validator whose consecutive-miss count reached the
    /// threshold this epoch and that was not already suspended (absence
    /// suspends, it never produces a slashing report).
    pub fn record_epoch<F>(
        &mut self,
        epoch: u64,
        expected: &[Address],
        mut participated: F,
        params: &RegistryParams,
    ) -> Vec<Address>
    where
        F: FnMut(&Address) -> bool,
    {
        let mut suspended_now = Vec::new();
        let threshold = params.liveness_max_missed_epochs;

        // Normalize the expected set: a validator named twice in one epoch
        // would otherwise have the same duty counted twice against them.
        // Miss state survives duty-free epochs on purpose: a slashed or
        // jailed validator drops out of the expected set, and its accrued
        // streak must stay exactly where it was, frozen, not vanish.
        let expected_set: std::collections::BTreeSet<Address> = expected.iter().copied().collect();

        for validator in &expected_set {
            if *validator == Address::zero() {
                continue;
            }
            if participated(validator) {
                // Reset on participation (consecutive, not cumulative).
                self.missed.remove(validator);
                self.streak_start_epoch.remove(validator);
                self.reported.remove(validator);
                continue;
            }

            let count = self.missed.entry(*validator).or_insert(0);
            if *count == 0 {
                self.streak_start_epoch.insert(*validator, epoch);
            }
            *count = count.saturating_add(1);
            let current = *count;

            // Threshold of 0 disables suspension entirely.
            if threshold > 0 && current >= threshold && !self.reported.contains_key(validator) {
                self.reported.insert(*validator, u64::MAX);
                suspended_now.push(*validator);
            }
        }

        suspended_now
    }

    /// Record one epoch's participation; absence suspends and never slashes:
    /// crossing `threshold` consecutive missed epochs emits a [`SuspensionNotice`]
    /// with `stake_slashed_atoms == 0` instead of a slashing report.
    pub fn record_suspension_epoch<F>(
        &mut self,
        epoch: u64,
        expected: &[Address],
        mut participated: F,
        threshold: u64,
    ) -> Vec<SuspensionNotice>
    where
        F: FnMut(&Address) -> bool,
    {
        let mut suspensions = Vec::new();
        let expected_set: BTreeSet<Address> = expected.iter().copied().collect();

        for validator in &expected_set {
            if *validator == Address::zero() {
                continue;
            }
            if participated(validator) {
                self.missed.remove(validator);
                self.streak_start_epoch.remove(validator);
                self.reported.remove(validator);
                continue;
            }

            let count = self.missed.entry(*validator).or_insert(0);
            if *count == 0 {
                self.streak_start_epoch.insert(*validator, epoch);
            }
            *count = count.saturating_add(1);
            let current = *count;

            if threshold > 0 && current >= threshold && !self.reported.contains_key(validator) {
                let start = self
                    .streak_start_epoch
                    .get(validator)
                    .copied()
                    .unwrap_or(epoch);
                suspensions.push(SuspensionNotice {
                    validator: *validator,
                    window_start_epoch: start,
                    window_end_epoch: epoch,
                    missed_epochs: current,
                    stake_slashed_atoms: 0,
                });
                self.reported.insert(*validator, u64::MAX);
            }
        }

        suspensions
    }
}

impl LivenessTracker {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.missed.is_empty() && self.streak_start_epoch.is_empty() && self.reported.is_empty()
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        // V4: each map carries its count, and a suspension also commits its
        // resume epoch (or the no-resume sentinel), not merely its address.
        //
        // Migration policy: see `BnsRegistry::root` (BDLM_BNS_REGISTRY_V2)
        // for the shared rule - the V-bumped roots activate with the hub
        // genesis, there is no pre-launch mainnet state to migrate, and a
        // post-launch bump needs its migration recorded in the same commit.
        hasher.update(b"BDLM_LIVENESS_TRACKER_V4");
        hasher.update((self.missed.len() as u64).to_le_bytes());
        for (addr, count) in &self.missed {
            hasher.update(addr.0);
            hasher.update(count.to_le_bytes());
        }
        hasher.update((self.streak_start_epoch.len() as u64).to_le_bytes());
        for (addr, epoch) in &self.streak_start_epoch {
            hasher.update(addr.0);
            hasher.update(epoch.to_le_bytes());
        }
        hasher.update((self.reported.len() as u64).to_le_bytes());
        for (addr, resume) in &self.reported {
            hasher.update(addr.0);
            hasher.update(resume.to_le_bytes());
        }
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    fn params(threshold: u64) -> RegistryParams {
        RegistryParams {
            liveness_max_missed_epochs: threshold,
            ..RegistryParams::default()
        }
    }

    /// A duplicate in the expected set is one duty, not two; a duty-free
    /// epoch freezes the miss state instead of extending or clearing it, so
    /// a jailed validator's streak survives the jail term unchanged.
    #[test]
    fn duplicates_count_once_and_duty_free_epochs_freeze_the_streak() {
        let mut t = LivenessTracker::new();
        let p = params(5);
        let v = addr(1);

        // Named twice, missed once: one strike, not two.
        let suspended = t.record_epoch(1, &[v, v], |_| false, &p);
        assert!(suspended.is_empty());
        assert_eq!(t.missed_count(&v), 1);

        // No duty at epoch 2: the strike is frozen, not cleared...
        t.record_epoch(2, &[], |_| false, &p);
        assert_eq!(t.missed_count(&v), 1);

        // ...and not double-counted either: one missed duty after the gap
        // is strike two, not three.
        let suspended = t.record_epoch(3, &[v], |_| false, &p);
        assert!(suspended.is_empty());
        assert_eq!(t.missed_count(&v), 2);
    }

    /// Each map is counted, so a row cannot slide from `missed` into
    /// `streak_start_epoch`: the same (address, u64) pairs placed in
    /// different maps give different roots.
    #[test]
    fn root_commits_each_map_count() {
        let mut a = LivenessTracker::new();
        a.missed.insert(addr(1), 5);
        let mut b = LivenessTracker::new();
        b.streak_start_epoch.insert(addr(1), 5);
        assert_ne!(a.root(), b.root());
        let mut c = LivenessTracker::new();
        c.reported.insert(addr(1), u64::MAX);
        let mut d = LivenessTracker::new();
        d.reported.insert(addr(1), u64::MAX);
        d.reported.insert(addr(2), u64::MAX);
        assert_ne!(c.root(), d.root());
        assert_ne!(LivenessTracker::new().root(), c.root());
        let mut resume_requested = c.clone();
        resume_requested.reported.insert(addr(1), 7);
        assert_ne!(c.root(), resume_requested.root());
    }

    /// Crossing the threshold suspends the validator; no slashing
    /// report is ever produced for absence.
    #[test]
    fn triggers_after_threshold_consecutive_misses() {
        let mut t = LivenessTracker::new();
        let p = params(3);
        let v = addr(1);
        // Two misses: no suspension yet.
        assert!(t.record_epoch(1, &[v], |_| false, &p).is_empty());
        assert!(t.record_epoch(2, &[v], |_| false, &p).is_empty());
        // Third consecutive miss crosses the threshold: suspension.
        let suspended = t.record_epoch(3, &[v], |_| false, &p);
        assert_eq!(suspended, vec![v]);
        assert!(t.is_suspended(&v));
    }

    #[test]
    fn resets_on_participation() {
        let mut t = LivenessTracker::new();
        let p = params(3);
        let v = addr(1);
        t.record_epoch(1, &[v], |_| false, &p);
        t.record_epoch(2, &[v], |_| false, &p);
        assert_eq!(t.missed_count(&v), 2);
        // Participates: counter resets.
        t.record_epoch(3, &[v], |_| true, &p);
        assert_eq!(t.missed_count(&v), 0);
        // Fresh streak needs the full threshold again.
        assert!(t.record_epoch(4, &[v], |_| false, &p).is_empty());
        assert!(t.record_epoch(5, &[v], |_| false, &p).is_empty());
        assert_eq!(t.record_epoch(6, &[v], |_| false, &p).len(), 1);
    }

    #[test]
    fn does_not_re_suspend_same_streak() {
        let mut t = LivenessTracker::new();
        let p = params(2);
        let v = addr(1);
        t.record_epoch(1, &[v], |_| false, &p);
        assert_eq!(t.record_epoch(2, &[v], |_| false, &p).len(), 1);
        // Still down at epoch 3 - no duplicate suspension.
        assert!(t.record_epoch(3, &[v], |_| false, &p).is_empty());
    }

    /// A resume requested at epoch `e` lifts the suspension at `e + 1`.
    #[test]
    fn resume_takes_effect_one_epoch_later() {
        let mut t = LivenessTracker::new();
        let p = params(1);
        let v = addr(1);
        assert_eq!(t.record_epoch(1, &[v], |_| false, &p), vec![v]);
        assert!(t.is_suspended(&v));
        t.request_resume(&v, 5);
        assert!(t.activate_due_resumes(5, 20).is_empty());
        assert_eq!(t.activate_due_resumes(6, 20), vec![v]);
        assert!(!t.is_suspended(&v));
        // Resume keeps the historical streak until real epoch participation.
        assert_eq!(t.missed_count(&v), 1);
        t.record_epoch(6, &[v], |_| true, &p);
        assert_eq!(t.missed_count(&v), 0);
    }

    #[test]
    fn threshold_zero_disables() {
        let mut t = LivenessTracker::new();
        let p = params(0);
        let v = addr(1);
        for e in 1..=20 {
            assert!(t.record_epoch(e, &[v], |_| false, &p).is_empty());
        }
    }

    #[test]
    fn liveness_rejects_request_resume_for_unsuspended_zero_and_sentinel_overflow() {
        let mut t = LivenessTracker::new();
        let active = addr(1);
        let empty_root = t.root();

        // Calling request_resume for an active (unsuspended) validator or zero
        // address must NOT insert them into `reported` or alter consensus root.
        t.request_resume(&active, 10);
        t.request_resume(&Address::zero(), 10);
        assert!(
            !t.is_suspended(&active),
            "unsuspended validator must not become suspended via request_resume"
        );
        assert!(
            !t.is_suspended(&Address::zero()),
            "zero address must not enter reported map"
        );
        assert_eq!(t.root(), empty_root);
        assert!(t.activate_due_resumes(11, 20).is_empty());

        // For an actually suspended validator, repeating request_resume later
        // or at u64::MAX must not postpone or cancel an earlier scheduled resume.
        let p = params(1);
        assert_eq!(t.record_epoch(1, &[active], |_| false, &p), vec![active]);
        t.request_resume(&active, 5); // scheduled for epoch 6
        t.request_resume(&active, 100); // must not postpone past 6
        t.request_resume(&active, u64::MAX); // must not overwrite with sentinel
        assert!(t.activate_due_resumes(5, 20).is_empty());
        assert_eq!(t.activate_due_resumes(6, 20), vec![active]);
    }

    #[test]
    fn liveness_rejects_u64_max_sentinel_reactivation_in_activate_due_resumes() {
        let mut t = LivenessTracker::new();
        let p = params(1);
        let v = addr(2);

        // Suspend `v` without ever calling `request_resume`.
        assert_eq!(t.record_epoch(1, &[v], |_| false, &p), vec![v]);
        assert!(t.is_suspended(&v));

        // Even at epoch u64::MAX, a validator that never requested a resume
        // (stored with u64::MAX sentinel) must NOT be reactivated.
        let due = t.activate_due_resumes(u64::MAX, 20);
        assert!(
            due.is_empty(),
            "never-resumed validator must not activate at u64::MAX sentinel"
        );
        assert!(t.is_suspended(&v));
    }

    #[test]
    fn liveness_rejects_zero_address_in_record_epoch_and_suspension_epoch() {
        let mut t = LivenessTracker::new();
        let p = params(1);
        let zero = Address::zero();

        let suspended = t.record_epoch(1, &[zero], |_| false, &p);
        assert!(suspended.is_empty(), "zero address must not be suspended");
        assert_eq!(t.missed_count(&zero), 0);
        assert!(!t.is_suspended(&zero));
        assert!(t.is_empty());

        let notices = t.record_suspension_epoch(2, &[zero], |_| false, 1);
        assert!(
            notices.is_empty(),
            "zero address must not emit a SuspensionNotice"
        );
        assert!(t.is_empty());
    }
}
