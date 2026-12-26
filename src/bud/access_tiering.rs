//! Access tiering and temperature observation log.
//! `src/bud/rpc.rs` records every read through it.
//!
//! [`AccessTierTracker`] records access observations, `TierTransition`
//! events and archival candidates. It only observes: no network converts an
//! object (`testnet_converts_objects() == false`), since a conversion is a
//! replacement and object replacement is closed on testnet. Sealed objects
//! (`is_sealed == true`) are never converted by validators.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::registry::ObjectKey;

/// Seconds in 7 days (hot window: `>= 5` accesses in 7 days).
const HOT_WINDOW_SECS: u64 = 7 * 86_400;

/// Minimum accesses inside [`HOT_WINDOW_SECS`] to classify an object as [`AccessTier::Hot`].
const HOT_MIN_ACCESSES: usize = 5;

/// Seconds in 90 days (cold window: `<= 1` access in 90 days).
const COLD_WINDOW_SECS: u64 = 90 * 86_400;

/// Maximum accesses inside [`COLD_WINDOW_SECS`] to classify an object as [`AccessTier::Cold`].
const COLD_MAX_ACCESSES: usize = 1;

/// Additional seconds (`30` days) an object must remain [`AccessTier::Cold`] before archival eligibility.
const COLD_DWELL_FOR_ARCHIVE_SECS: u64 = 30 * 86_400;

/// Observed access temperature tier.
///
/// Convenience: the tier `record_access` answers; `src/bud/rpc.rs` records every read through
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessTier {
    Hot,
    Normal,
    Cold,
}

/// Logged tier transition observation (`TierTransition`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct TierTransition {
    pub object: ObjectKey,
    pub from: AccessTier,
    pub to: AccessTier,
    pub observed_at_secs: u64,
    pub archival_candidate: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ObjectAccessLog {
    is_sealed: bool,
    current_tier: Option<AccessTier>,
    cold_since_secs: Option<u64>,
    recent_access_secs: Vec<u64>,
}

/// Node-local access estimator recording temperature transitions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessTierTracker {
    #[serde(with = "crate::core::map_keys")]
    objects: BTreeMap<ObjectKey, ObjectAccessLog>,
    transitions: Vec<TierTransition>,
    /// The bytes read of sealed objects, by the size class of the volume (0
    /// for an object of no class). When, and of which, is written nowhere.
    #[serde(default)]
    sealed_bytes: BTreeMap<u8, u64>,
}

const MAX_TRACKED_OBJECTS: usize = 65_536;
const MAX_ACCESS_SAMPLES_PER_OBJECT: usize = 64;
const MAX_TRANSITION_LOG: usize = 4_096;

impl AccessTierTracker {
    /// Whether testnet converts cold public objects to an archival codec. It
    /// does not: a conversion is an object replacement, and replacement is
    /// closed on testnet. The tracker only observes.
    #[must_use]
    #[cfg(test)]
    const fn testnet_converts_objects() -> bool {
        false
    }

    /// Track a newly observed object (`is_sealed` prevents validator-side tier conversion
    /// and latches monotonically so a sealed object is never downgraded to public).
    fn track_object(&mut self, object: ObjectKey, is_sealed: bool) {
        if let Some(existing) = self.objects.get_mut(&object) {
            existing.is_sealed |= is_sealed;
            return;
        }
        if self.objects.len() >= MAX_TRACKED_OBJECTS {
            if let Some(evict) = self.objects.keys().next().copied() {
                self.objects.remove(&evict);
            }
        }
        self.objects.insert(
            object,
            ObjectAccessLog {
                is_sealed,
                current_tier: Some(AccessTier::Normal),
                cold_since_secs: None,
                recent_access_secs: Vec::new(),
            },
        );
    }

    /// Record a paid view or gateway read at `now_secs` and evaluate tier change.
    /// Convenience: `src/bud/rpc.rs` records every read through it. A sealed
    /// object leaves no time and no entry: [`Self::record_sealed`] counts it.
    pub fn record_access(
        &mut self,
        object: ObjectKey,
        is_sealed: bool,
        now_secs: u64,
    ) -> AccessTier {
        if is_sealed {
            self.objects.remove(&object);
            self.transitions.retain(|t| t.object != object);
            return AccessTier::Normal;
        }
        self.track_object(object, false);
        if let Some(entry) = self.objects.get_mut(&object) {
            let cutoff = now_secs.saturating_sub(COLD_WINDOW_SECS);
            entry.recent_access_secs.retain(|&ts| ts >= cutoff);
            if entry.recent_access_secs.len() >= MAX_ACCESS_SAMPLES_PER_OBJECT {
                let drop_n = entry.recent_access_secs.len() + 1 - MAX_ACCESS_SAMPLES_PER_OBJECT;
                entry.recent_access_secs.drain(..drop_n);
            }
            entry.recent_access_secs.push(now_secs);
        }
        self.evaluate_tier(object, now_secs)
    }

    /// Count `bytes` read of a sealed object that is `object_len` long.
    pub fn record_sealed(&mut self, object_len: u64, bytes: u64) {
        let class = usize::try_from(object_len)
            .ok()
            .and_then(super::sealed_volume::Class::of_object)
            .map_or(0, |class| class.ticket().class());
        let sum = self.sealed_bytes.entry(class).or_default();
        *sum = sum.saturating_add(bytes);
    }

    /// The bytes read of sealed objects, by size class.
    ///
    /// Convenience: `src/tests/bud_sealed_volume.rs` reads the count; it
    /// names no object.
    #[must_use]
    pub const fn sealed_bytes(&self) -> &BTreeMap<u8, u64> {
        &self.sealed_bytes
    }

    /// Evaluate the current [`AccessTier`] of `object` at `now_secs` and append a
    /// [`TierTransition`] if its tier changed.
    fn evaluate_tier(&mut self, object: ObjectKey, now_secs: u64) -> AccessTier {
        let Some(entry) = self.objects.get_mut(&object) else {
            return AccessTier::Normal;
        };
        let hot_cutoff = now_secs.saturating_sub(HOT_WINDOW_SECS);
        let cold_cutoff = now_secs.saturating_sub(COLD_WINDOW_SECS);
        entry.recent_access_secs.retain(|&ts| ts >= cold_cutoff);

        let hot_hits = entry
            .recent_access_secs
            .iter()
            .filter(|&&ts| ts >= hot_cutoff)
            .count();
        let cold_hits = entry.recent_access_secs.len();

        let next_tier = if hot_hits >= HOT_MIN_ACCESSES {
            AccessTier::Hot
        } else if cold_hits <= COLD_MAX_ACCESSES {
            AccessTier::Cold
        } else {
            AccessTier::Normal
        };

        if next_tier == AccessTier::Cold {
            if entry.cold_since_secs.is_none() {
                entry.cold_since_secs = Some(now_secs);
            }
        } else {
            entry.cold_since_secs = None;
        }

        let archival_candidate = !entry.is_sealed
            && next_tier == AccessTier::Cold
            && entry
                .cold_since_secs
                .is_some_and(|since| now_secs.saturating_sub(since) >= COLD_DWELL_FOR_ARCHIVE_SECS);

        let prev = entry.current_tier.unwrap_or(AccessTier::Normal);
        if prev != next_tier {
            entry.current_tier = Some(next_tier);
            if self.transitions.len() >= MAX_TRANSITION_LOG {
                let drop_n = self.transitions.len() + 1 - MAX_TRANSITION_LOG;
                self.transitions.drain(..drop_n);
            }
            self.transitions.push(TierTransition {
                object,
                from: prev,
                to: next_tier,
                observed_at_secs: now_secs,
                archival_candidate,
            });
        }
        next_tier
    }

    /// Recorded [`TierTransition`] observations.
    #[must_use]
    #[cfg(test)]
    fn transitions(&self) -> &[TierTransition] {
        &self.transitions
    }

    /// Return public objects eligible for archival `SlowY` / Codec `13` conversion
    /// when expansion-tier conversion is enabled.
    ///
    /// Off on testnet (`AccessTierTracker::testnet_converts_objects() == false`);
    /// returns an empty list when `expansion_enabled == false` and never
    /// selects sealed objects (`is_sealed == true`).
    #[must_use]
    #[cfg(test)]
    fn expansion_archival_candidates(
        &self,
        now_secs: u64,
        expansion_enabled: bool,
    ) -> Vec<ObjectKey> {
        if !expansion_enabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (obj, log) in &self.objects {
            if !log.is_sealed
                && log.current_tier == Some(AccessTier::Cold)
                && log.cold_since_secs.is_some_and(|since| {
                    now_secs.saturating_sub(since) >= COLD_DWELL_FOR_ARCHIVE_SECS
                })
            {
                out.push(*obj);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_and_cold_thresholds_record_transitions_and_convert() {
        assert!(!AccessTierTracker::testnet_converts_objects());
        let mut tracker = AccessTierTracker::default();
        let obj = [0x42u8; 32];
        tracker.track_object(obj, false);

        // Zero accesses over 90 days -> Cold.
        assert_eq!(tracker.evaluate_tier(obj, 100 * 86_400), AccessTier::Cold);
        assert_eq!(tracker.transitions().len(), 1);
        assert_eq!(tracker.transitions()[0].to, AccessTier::Cold);

        // 5 accesses within 7 days -> Hot.
        let base = 101 * 86_400;
        for i in 0..5 {
            tracker.record_access(obj, false, base + i * 60);
        }
        assert_eq!(tracker.evaluate_tier(obj, base + 600), AccessTier::Hot);
        assert_eq!(tracker.transitions().last().unwrap().to, AccessTier::Hot);
        // Sealed flag latches permanently even if first tracked with `is_sealed = false`.
        let latched = [0x55u8; 32];
        tracker.track_object(latched, false);
        tracker.track_object(latched, true);
        tracker.track_object(latched, false);
        assert_eq!(
            tracker.evaluate_tier(latched, 100 * 86_400),
            AccessTier::Cold
        );
        assert!(
            !tracker
                .expansion_archival_candidates(135 * 86_400, true)
                .contains(&latched),
            "sealed-latched object must never be selected for validator SlowY conversion"
        );
    }

    #[test]
    fn expansion_archival_candidates_work_when_testnet_converts_enabled() {
        let mut tracker = AccessTierTracker::default();
        let pub_obj = [0x11u8; 32];
        let sealed_obj = [0x22u8; 32];
        tracker.track_object(pub_obj, false);
        tracker.track_object(sealed_obj, true);
        assert_eq!(
            tracker.evaluate_tier(pub_obj, 100 * 86_400),
            AccessTier::Cold
        );
        assert_eq!(
            tracker.evaluate_tier(sealed_obj, 100 * 86_400),
            AccessTier::Cold
        );

        let after_dwell = 100 * 86_400 + COLD_DWELL_FOR_ARCHIVE_SECS;
        assert!(tracker
            .expansion_archival_candidates(after_dwell, false)
            .is_empty());
        assert!(tracker
            .expansion_archival_candidates(
                after_dwell,
                AccessTierTracker::testnet_converts_objects(),
            )
            .is_empty());
        let cands = tracker.expansion_archival_candidates(after_dwell, true);
        assert_eq!(cands, vec![pub_obj]);
    }
}
