//! Lane parameters: the testnet defaults of locked dual finality and the
//! bounds written in code.
//!
//! Every parameter below is a testnet default that a protocol decision may
//! change, and only inside the `[min, max]` written here (constitutional
//! guardrail: no parameter leaves its coded bounds). The quorum itself,
//! `floor(2N/3) + 1` in each lane, is not a parameter.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (docs/pq/LDF_DESIGN.md section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A lane parameter a decision may change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LaneParam {
    /// Seats of the work-lane committee per epoch.
    WorkCommitteeSeats,
    /// Committee seats one work-lane validator may hold.
    WorkSeatsPerValidator,
    /// Delay-ladder ticks per lock.
    LadderTicks,
    /// Delay-ladder intermediate values per lock.
    LadderCheckpoints,
    /// Milliseconds a lock candidate of rank `k` waits per rank.
    LockRankTimeoutMs,
    /// Lock candidates per `(height, round)`.
    MaxLockRanks,
    /// The signing-lane round from which an unlocked parent may be built on.
    ProvisionalMinRound,
    /// Epochs between double-signature evidence entering and the slash.
    SlashExecutionDelayEpochs,
    /// Checkpoints without a quorum before absent weight starts to leak.
    LeakStartCheckpoints,
    /// Basis points of absent weight that leak per checkpoint.
    LeakBps,
    /// Seconds between deep locks.
    DeepLockIntervalSecs,
    /// Share of the net fee paid to the work lane, in basis points.
    WorkFeeShareBps,
    /// Share of the epoch consensus payout paid to the work lane.
    WorkShareOfConsensusBps,
    /// Checkpoints after which an echo domain counts as stale.
    EchoStaleCheckpoints,
    /// Confirmations before a proof-of-work echo counts.
    WorkEchoMinConf,
    /// Overlap cap for echo domains of one family, in basis points.
    OverlapCapBps,
    /// Blocks a full node keeps vote openings and transaction witnesses.
    WitnessRetentionBlocks,
    /// Epochs an epoch-end open blob is kept.
    EpochBlobTtlEpochs,
    /// Epochs before the era end an ordinary key handover must land.
    KeyChangeDelayEpochs,
    /// Epochs before an emergency key handover takes effect.
    EmergencyKeyDelayEpochs,
    /// Epochs in shadow mode without divergence before proofs may decide.
    ShadowMinEpochs,
    /// Consecutive epochs without a proof before proven mode falls back.
    ProofMissLimit,
    /// Epochs a prover has to deliver an epoch proof.
    ProofDeadlineEpochs,
    /// Vote openings a sampling full node checks per certificate.
    SampleOpenings,
    /// Epochs of the work-credit window.
    WorkCreditWindowEpochs,
    /// Minimum work credit in the window for a committee seat.
    WorkCreditMin,
    /// Epochs at the start during which only the bond decides seats.
    WorkBootstrapEpochs,
}

impl crate::core::map_keys::MapKey for LaneParam {
    fn to_key_string(&self) -> String {
        format!("{self:?}")
    }
    fn from_key_string(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|param| format!("{param:?}") == s)
            .ok_or_else(|| format!("unknown lane parameter in map key `{s}`"))
    }
}

/// A parameter's default and coded bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamBound {
    /// The testnet default.
    pub default: u64,
    /// The lowest value a decision may set.
    pub min: u64,
    /// The highest value a decision may set.
    pub max: u64,
}

impl LaneParam {
    /// Every parameter, in declaration order.
    pub const ALL: [Self; 27] = [
        Self::WorkCommitteeSeats,
        Self::WorkSeatsPerValidator,
        Self::LadderTicks,
        Self::LadderCheckpoints,
        Self::LockRankTimeoutMs,
        Self::MaxLockRanks,
        Self::ProvisionalMinRound,
        Self::SlashExecutionDelayEpochs,
        Self::LeakStartCheckpoints,
        Self::LeakBps,
        Self::DeepLockIntervalSecs,
        Self::WorkFeeShareBps,
        Self::WorkShareOfConsensusBps,
        Self::EchoStaleCheckpoints,
        Self::WorkEchoMinConf,
        Self::OverlapCapBps,
        Self::WitnessRetentionBlocks,
        Self::EpochBlobTtlEpochs,
        Self::KeyChangeDelayEpochs,
        Self::EmergencyKeyDelayEpochs,
        Self::ShadowMinEpochs,
        Self::ProofMissLimit,
        Self::ProofDeadlineEpochs,
        Self::SampleOpenings,
        Self::WorkCreditWindowEpochs,
        Self::WorkCreditMin,
        Self::WorkBootstrapEpochs,
    ];

    /// The parameter's default and bounds.
    #[must_use]
    pub const fn bound(self) -> ParamBound {
        const fn b(default: u64, min: u64, max: u64) -> ParamBound {
            ParamBound { default, min, max }
        }
        match self {
            Self::WorkCommitteeSeats => b(32, 16, 128),
            Self::WorkSeatsPerValidator => b(2, 1, 4),
            Self::LadderTicks => b(
                crate::consensus::poh::LADDER_TICKS,
                crate::consensus::poh::LADDER_TICKS_MIN,
                crate::consensus::poh::LADDER_TICKS_MAX,
            ),
            Self::LadderCheckpoints => b(
                crate::consensus::poh::LADDER_CHECKPOINTS,
                crate::consensus::poh::LADDER_CHECKPOINTS_MIN,
                crate::consensus::poh::LADDER_CHECKPOINTS_MAX,
            ),
            Self::LockRankTimeoutMs => b(1_000, 250, 10_000),
            Self::MaxLockRanks => b(3, 1, 8),
            Self::ProvisionalMinRound => b(2, 1, 16),
            Self::SlashExecutionDelayEpochs => b(2, 1, 64),
            Self::LeakStartCheckpoints => b(64, 8, 4_096),
            Self::LeakBps => b(100, 1, 1_000),
            Self::DeepLockIntervalSecs => b(3_600, 600, 86_400),
            Self::WorkFeeShareBps => b(2_500, 0, 5_000),
            Self::WorkShareOfConsensusBps => b(2_500, 0, 5_000),
            Self::EchoStaleCheckpoints => b(8, 2, 1_024),
            Self::WorkEchoMinConf => b(6, 1, 1_000),
            Self::OverlapCapBps => b(3_334, 1_000, 5_000),
            Self::WitnessRetentionBlocks => b(100_000, 10_000, 10_000_000),
            Self::EpochBlobTtlEpochs => b(1_000, 32, 1_000_000),
            Self::KeyChangeDelayEpochs => b(64, 4, 1_024),
            Self::EmergencyKeyDelayEpochs => b(2, 1, 64),
            Self::ShadowMinEpochs => b(10_000, 1_000, 1_000_000),
            Self::ProofMissLimit => b(3, 1, 64),
            Self::ProofDeadlineEpochs => b(1, 1, 16),
            Self::SampleOpenings => b(16, 4, 128),
            Self::WorkCreditWindowEpochs => b(16, 1, 1_024),
            Self::WorkCreditMin => b(1, 0, 1_000_000),
            Self::WorkBootstrapEpochs => b(16, 0, 1_024),
        }
    }
}

/// Why a parameter change was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamError {
    /// The value is outside the coded bounds.
    OutOfBounds {
        /// The parameter.
        param: LaneParam,
        /// The refused value.
        value: u64,
        /// Its bounds.
        bound: (u64, u64),
    },
    /// The change would break a relation between parameters.
    Relation(&'static str),
}

impl std::fmt::Display for ParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutOfBounds {
                param,
                value,
                bound,
            } => write!(
                f,
                "{param:?} = {value} is outside its bounds [{}, {}]",
                bound.0, bound.1
            ),
            Self::Relation(why) => write!(f, "lane parameters: {why}"),
        }
    }
}

impl std::error::Error for ParamError {}

/// The lane parameters of a chain. Ordered map: consensus data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneParams {
    #[serde(with = "crate::core::map_keys")]
    values: BTreeMap<LaneParam, u64>,
}

impl Default for LaneParams {
    fn default() -> Self {
        Self {
            values: LaneParam::ALL
                .iter()
                .map(|p| (*p, p.bound().default))
                .collect(),
        }
    }
}

impl LaneParams {
    /// The value of a parameter.
    #[must_use]
    pub fn get(&self, param: LaneParam) -> u64 {
        self.values
            .get(&param)
            .copied()
            .unwrap_or(param.bound().default)
    }

    /// Set a parameter. The value must lie inside its coded bounds and the
    /// result must keep the relations [`Self::check_relations`] holds;
    /// otherwise nothing changes.
    ///
    /// # Errors
    ///
    /// [`ParamError`] naming the refused bound or relation.
    pub fn set(
        &mut self,
        param: LaneParam,
        value: u64,
        epoch_len: u64,
        slot_ms: u64,
    ) -> Result<(), ParamError> {
        let bound = param.bound();
        if value < bound.min || value > bound.max {
            return Err(ParamError::OutOfBounds {
                param,
                value,
                bound: (bound.min, bound.max),
            });
        }
        let mut next = self.clone();
        next.values.insert(param, value);
        next.check_relations(epoch_len, slot_ms)?;
        *self = next;
        Ok(())
    }

    /// The deep-lock interval in blocks for a network's slot length.
    #[must_use]
    pub fn deep_lock_interval_blocks(&self, slot_ms: u64) -> u64 {
        if slot_ms == 0 {
            return 0;
        }
        self.get(LaneParam::DeepLockIntervalSecs)
            .saturating_mul(1_000)
            / slot_ms
    }

    /// The relations between parameters: the deep-lock interval is a whole
    /// number of epochs, the epoch blob outlives the deep-lock interval, the
    /// witness window outlives the proof deadline, and the ladder's
    /// checkpoints divide its ticks.
    ///
    /// # Errors
    ///
    /// [`ParamError::Relation`] naming the first relation that fails.
    pub fn check_relations(&self, epoch_len: u64, slot_ms: u64) -> Result<(), ParamError> {
        if epoch_len == 0 || slot_ms == 0 {
            return Err(ParamError::Relation("zero epoch length or slot"));
        }
        let interval_ms = self
            .get(LaneParam::DeepLockIntervalSecs)
            .saturating_mul(1_000);
        if !interval_ms.is_multiple_of(slot_ms) {
            return Err(ParamError::Relation(
                "the deep-lock interval is not a whole number of slots",
            ));
        }
        let blocks = self.deep_lock_interval_blocks(slot_ms);
        if blocks == 0 || !blocks.is_multiple_of(epoch_len) {
            return Err(ParamError::Relation(
                "the deep-lock interval is not a whole number of epochs",
            ));
        }
        if self.get(LaneParam::EpochBlobTtlEpochs) <= blocks / epoch_len {
            return Err(ParamError::Relation(
                "the epoch blob must outlive the deep-lock interval",
            ));
        }
        let deadline_blocks = self
            .get(LaneParam::ProofDeadlineEpochs)
            .saturating_mul(epoch_len);
        if self.get(LaneParam::WitnessRetentionBlocks) <= deadline_blocks {
            return Err(ParamError::Relation(
                "the witness window must outlive the proof deadline",
            ));
        }
        if !self
            .get(LaneParam::LadderTicks)
            .is_multiple_of(self.get(LaneParam::LadderCheckpoints))
        {
            return Err(ParamError::Relation(
                "the ladder checkpoints must divide the ladder ticks",
            ));
        }
        Ok(())
    }

    /// The ladder parameters these lane parameters select.
    #[must_use]
    pub fn ladder(&self) -> crate::consensus::poh::LadderParams {
        crate::consensus::poh::LadderParams {
            ticks: self.get(LaneParam::LadderTicks),
            checkpoints: self.get(LaneParam::LadderCheckpoints),
        }
    }

    /// Committee seats at opening: `min(WorkCommitteeSeats, seats per
    /// validator x work-lane validators)`, never below the floor of 16
    /// unless there are too few validators to fill it.
    ///
    /// WIRING: the committee draw reads it once the node runs the work lane (docs/pq/LDF_DESIGN.md section 18).
    #[must_use]
    pub fn opening_committee_seats(&self, work_validators: u64) -> u64 {
        self.get(LaneParam::WorkCommitteeSeats).min(
            self.get(LaneParam::WorkSeatsPerValidator)
                .saturating_mul(work_validators),
        )
    }
}

/// The quorum of a lane of `total` weight: `floor(2 total / 3) + 1`.
#[must_use]
pub const fn quorum(total: u64) -> u64 {
    (total as u128 * 2 / 3) as u64 + 1
}

#[cfg(test)]
mod params_tests {
    use super::*;

    /// The Kani harness `ldf_quorum_is_the_least_weight_above_two_thirds`
    /// proves its property on a literal copy of [`quorum`] in
    /// `kani/src/lib.rs`; this test fails when the two drift apart.
    #[test]
    fn ldf_quorum_matches_the_kani_mirror() {
        let kani = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("kani/src/lib.rs"),
        )
        .expect("kani mirror");
        assert!(kani.contains(
            "pub const fn ldf_quorum(total: u64) -> u64 {\n    (total as u128 * 2 / 3) as u64 + 1\n}"
        ));
        for total in [0u64, 1, 2, 3, 4, 40, 128, u64::MAX] {
            assert!(u128::from(quorum(total)) * 3 > u128::from(total) * 2);
            assert!(u128::from(quorum(total) - 1) * 3 <= u128::from(total) * 2);
        }
    }

    #[test]
    fn defaults_sit_inside_their_bounds_and_relations_hold_on_every_network() {
        for p in LaneParam::ALL {
            let b = p.bound();
            assert!(b.min <= b.default && b.default <= b.max, "{p:?}");
        }
        let params = LaneParams::default();
        for (epoch_len, slot_ms, blocks) in
            [(50, 3_000, 1_200), (100, 6_000, 600), (10, 1_000, 3_600)]
        {
            assert_eq!(params.check_relations(epoch_len, slot_ms), Ok(()));
            assert_eq!(params.deep_lock_interval_blocks(slot_ms), blocks);
        }
    }

    #[test]
    fn a_value_outside_its_bounds_is_refused_and_nothing_changes() {
        let mut params = LaneParams::default();
        let before = params.clone();
        assert!(matches!(
            params.set(LaneParam::WorkCommitteeSeats, 15, 50, 3_000),
            Err(ParamError::OutOfBounds { .. })
        ));
        assert!(matches!(
            params.set(LaneParam::ProvisionalMinRound, 0, 50, 3_000),
            Err(ParamError::OutOfBounds { .. })
        ));
        assert_eq!(params, before);
        assert_eq!(
            params.set(LaneParam::WorkCommitteeSeats, 64, 50, 3_000),
            Ok(())
        );
        assert_eq!(params.get(LaneParam::WorkCommitteeSeats), 64);
    }

    #[test]
    fn a_change_that_breaks_a_relation_is_refused() {
        let mut params = LaneParams::default();
        // 3,610 s is not a whole number of 3 s slots.
        assert!(matches!(
            params.set(LaneParam::DeepLockIntervalSecs, 3_610, 50, 3_000),
            Err(ParamError::Relation(_))
        ));
        assert!(params
            .set(LaneParam::EpochBlobTtlEpochs, 24, 50, 3_000)
            .is_err());
    }

    #[test]
    fn quorum_is_two_thirds_plus_one() {
        assert_eq!(quorum(3), 3);
        assert_eq!(quorum(16), 11);
        assert_eq!(quorum(32), 22);
        assert_eq!(quorum(128), 86);
        assert_eq!(quorum(0), 1);
    }

    #[test]
    fn opening_committee_follows_the_validator_count() {
        let params = LaneParams::default();
        assert_eq!(params.opening_committee_seats(8), 16);
        assert_eq!(params.opening_committee_seats(40), 32);
    }
}
