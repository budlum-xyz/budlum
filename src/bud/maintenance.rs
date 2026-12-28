//! Repair ordering under network shrink and the B.U.D. storage health
//! metrics, for the validator maintenance engine and `BudRpcService`
//! telemetry.
//!
//! * Repair fires at the first loss: a lost share is renewed at the next
//!   epoch boundary. When the backlog is long, the segments with the
//!   smallest remaining fault margin (`f - lost_shares`) go first.
//! * The new holder of a renewal is drawn by the placement rule
//!   ([`super::placement::renewal_holder`]), skipping the segment's holders
//!   and validators that declined the content.
//! * Exposes the four canonical B.U.D. Prometheus metrics:
//!   `budlum_bud_segments_at_risk`, `budlum_bud_repair_backlog`,
//!   `budlum_bud_audit_latency`, and `budlum_bud_custody_bytes{class}`.

use super::registry::ObjectKey;
use std::fmt::Write as _;

/// This type is exposed for library users through the re-export in `src/bud/mod.rs`.
///
/// Health snapshot of one segment for shrink-aware repair scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentRisk {
    /// Object commitment.
    pub object: ObjectKey,
    /// Segment index.
    pub segment: u64,
    /// Maximum tolerable lost holders (`f`) of the segment's placement.
    pub max_lost_shares: u64,
    /// Currently lost, declined or released shares of the segment.
    pub lost_shares: u64,
    /// Whether other objects lean on this one: its loss would take them too.
    pub leaned_on: bool,
}

impl SegmentRisk {
    /// Remaining share losses the segment can absorb (`f - lost_shares`).
    #[must_use]
    const fn remaining_margin(&self) -> u64 {
        self.max_lost_shares.saturating_sub(self.lost_shares)
    }

    /// Whether the segment needs repair: any loss does.
    #[must_use]
    const fn needs_repair(&self) -> bool {
        self.lost_shares > 0
    }
}

/// This function is exposed for library users through the re-export in `src/bud/mod.rs`.
///
/// Order due repairs so segments closest to their fault ceiling `f` (smallest
/// `remaining_margin`) are repaired first during network shrink. Of two as
/// close, the one others lean on goes first.
#[must_use]
pub fn prioritize_shrink_repairs(segments: &[SegmentRisk]) -> Vec<SegmentRisk> {
    let mut due: Vec<SegmentRisk> = segments
        .iter()
        .copied()
        .filter(SegmentRisk::needs_repair)
        .collect();
    due.sort_by(|a, b| {
        a.remaining_margin()
            .cmp(&b.remaining_margin())
            .then_with(|| b.leaned_on.cmp(&a.leaned_on))
            .then_with(|| b.lost_shares.cmp(&a.lost_shares))
            .then_with(|| a.object.cmp(&b.object))
            .then_with(|| a.segment.cmp(&b.segment))
    });
    due
}

/// Canonical B.U.D. storage maintenance metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudStorageMetrics {
    /// `budlum_bud_segments_at_risk`: segments with `lost_shares > 0`.
    pub segments_at_risk: u64,
    /// `budlum_bud_repair_backlog`: segments at or above the `f / 2` repair trigger.
    pub repair_backlog: u64,
    /// `budlum_bud_audit_latency`: p50/observed audit response latency in epochs.
    pub audit_latency_epochs: u64,
    /// `budlum_bud_custody_bytes{class="full"}`.
    pub custody_bytes_full: u64,
    /// `budlum_bud_custody_bytes{class="mobile"}`.
    pub custody_bytes_mobile: u64,
}

impl BudStorageMetrics {
    /// Render Prometheus text exposition lines for the four B.U.D. storage gauges.
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(320);
        let _ = writeln!(out, "budlum_bud_segments_at_risk {}", self.segments_at_risk);
        let _ = writeln!(out, "budlum_bud_repair_backlog {}", self.repair_backlog);
        let _ = writeln!(
            out,
            "budlum_bud_audit_latency {}",
            self.audit_latency_epochs
        );
        let _ = writeln!(
            out,
            "budlum_bud_custody_bytes{{class=\"full\"}} {}",
            self.custody_bytes_full
        );
        let _ = writeln!(
            out,
            "budlum_bud_custody_bytes{{class=\"mobile\"}} {}",
            self.custody_bytes_mobile
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shrink_repairs_prioritize_smallest_fault_margin_first() {
        let risks = vec![
            SegmentRisk {
                object: [1; 32],
                segment: 0,
                max_lost_shares: 10,
                lost_shares: 5, // margin 5
                leaned_on: false,
            },
            SegmentRisk {
                object: [2; 32],
                segment: 0,
                max_lost_shares: 6,
                lost_shares: 5, // margin 1 -> urgent!
                leaned_on: false,
            },
            SegmentRisk {
                object: [3; 32],
                segment: 0,
                max_lost_shares: 10,
                lost_shares: 1, // margin 9: one loss is already due
                leaned_on: false,
            },
            SegmentRisk {
                object: [4; 32],
                segment: 0,
                max_lost_shares: 10,
                lost_shares: 0, // nothing lost
                leaned_on: false,
            },
        ];
        let ordered = prioritize_shrink_repairs(&risks);
        assert_eq!(ordered.len(), 3);
        assert_eq!(ordered[0].object, [2; 32]);
        assert_eq!(ordered[1].object, [1; 32]);
        assert_eq!(ordered[2].object, [3; 32]);
    }

    #[test]
    fn of_two_as_close_the_one_others_lean_on_is_repaired_first() {
        let risk = |object, leaned_on| SegmentRisk {
            object: [object; 32],
            segment: 0,
            max_lost_shares: 9,
            lost_shares: 4,
            leaned_on,
        };
        let ordered = prioritize_shrink_repairs(&[risk(1, false), risk(2, true)]);
        assert_eq!(ordered[0].object, [2; 32]);
    }

    #[test]
    fn prometheus_metrics_export_all_four_bud_series() {
        let m = BudStorageMetrics {
            segments_at_risk: 3,
            repair_backlog: 1,
            audit_latency_epochs: 1,
            custody_bytes_full: 12_000_000,
            custody_bytes_mobile: 6_000_000,
        };
        let text = m.render_prometheus();
        assert!(text.contains("budlum_bud_segments_at_risk 3"));
        assert!(text.contains("budlum_bud_repair_backlog 1"));
        assert!(text.contains("budlum_bud_audit_latency 1"));
        assert!(text.contains("budlum_bud_custody_bytes{class=\"full\"} 12000000"));
        assert!(text.contains("budlum_bud_custody_bytes{class=\"mobile\"} 6000000"));
    }
}
