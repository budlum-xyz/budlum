//! LDF parameters (testnet and mainnet target).
//!
//! | Parameter | Testnet | Mainnet target |
//! |---|---|---|
//! | slot / epoch / checkpoint | 3 s / 50 slots / 5 blocks | 6 s / 100 slots / 10 blocks |
//! | `WORK_COMMITTEE_SEATS` | 32 (`min(32, 2 × B)` at launch, floor 16) | measured |
//! | `WORK_SEATS_PER_VALIDATOR` | 2 | 2 |
//! | `MAX_LOCK_RANKS`, `LOCK_RANK_TIMEOUT_MS` | 3, 1000 | 3, measured |
//! | `PROVISIONAL_MIN_ROUND` | 2 | 2 |
//! | `LEAK_START_CHECKPOINTS` | 64 | measured |
//! | `DEEP_LOCK_INTERVAL` | 3,600 s = 1,200 blocks | 3,600 s = 600 blocks |
//! | `WORK_FEE_SHARE_BPS`, `WORK_SHARE_OF_CONSENSUS_BPS` | 2500, 2500 | measured |
//! | `ECHO_STALE_CHECKPOINTS` | 8 | 8 |
//! | `OVERLAP_CAP_BPS` | 3334 | 1000 |
//! | `WORK_ECHO_MIN_CONF` | 6 | per domain |

use serde::{Deserialize, Serialize};

/// Seats one work-lane member can hold in the committee.
pub const WORK_SEATS_PER_VALIDATOR: u32 = 2;
/// The deep lock interval in seconds.
pub const DEEP_LOCK_INTERVAL_SECS: u64 = 3_600;
/// Validators each lane needs at the network launch.
pub const MIN_LANE_VALIDATORS: usize = 8;

/// Checkpoints within which a checkpoint's LDF certificate digest must
/// appear in a block header. A certificate carried later is refused, and the
/// checkpoint counts as missed.
pub const CERTIFICATE_WINDOW_CHECKPOINTS: u64 = 2;

/// The LDF parameters of one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfParams {
    /// Slot length in seconds.
    pub slot_secs: u64,
    /// Slots per epoch.
    pub epoch_slots: u64,
    /// Blocks per checkpoint.
    pub checkpoint_blocks: u64,
    /// Committee seats when lane B is large enough.
    pub work_committee_seats: u32,
    /// The committee never has fewer seats than this (or `2 × B` when lane B
    /// is smaller).
    pub work_committee_min_seats: u32,
    /// Lock leaders tried per block before the block goes provisional.
    pub max_lock_ranks: u32,
    /// How long a lock rank has before the next rank takes over.
    pub lock_rank_timeout_ms: u64,
    /// The round from which a block without a lock is accepted as
    /// provisional.
    pub provisional_min_round: u32,
    /// Checkpoints without a quorum before the absent weight starts to leak.
    pub leak_start_checkpoints: u64,
    /// Blocks between deep locks (`3,600 s / slot`).
    pub deep_lock_interval: u64,
    /// The work lane's share of transaction fees, in basis points.
    pub work_fee_share_bps: u16,
    /// The work lane's share of the consensus reward, in basis points.
    pub work_share_of_consensus_bps: u16,
    /// Checkpoints after which an echo domain's attestation is stale.
    pub echo_stale_checkpoints: u64,
    /// The largest signer intersection two echo domains of one family may
    /// have and still count separately, in basis points.
    pub overlap_cap_bps: u16,
    /// Confirmations a `Work` family echo needs before it counts.
    pub work_echo_min_conf: u64,
    /// The finality policy id the headers carry.
    pub finality_policy_id: u32,
}

impl LdfParams {
    /// The testnet parameters.
    #[must_use]
    pub const fn testnet() -> Self {
        Self {
            slot_secs: 3,
            epoch_slots: 50,
            checkpoint_blocks: 5,
            work_committee_seats: 32,
            work_committee_min_seats: 16,
            max_lock_ranks: 3,
            lock_rank_timeout_ms: 1_000,
            provisional_min_round: 2,
            leak_start_checkpoints: 64,
            deep_lock_interval: DEEP_LOCK_INTERVAL_SECS / 3,
            work_fee_share_bps: 2_500,
            work_share_of_consensus_bps: 2_500,
            echo_stale_checkpoints: 8,
            overlap_cap_bps: 3_334,
            work_echo_min_conf: 6,
            finality_policy_id: crate::settlement::global_block::FINALITY_POLICY_ID,
        }
    }

    /// The mainnet target parameters.
    #[must_use]
    pub const fn mainnet() -> Self {
        Self {
            slot_secs: 6,
            epoch_slots: 100,
            checkpoint_blocks: 10,
            deep_lock_interval: DEEP_LOCK_INTERVAL_SECS / 6,
            overlap_cap_bps: 1_000,
            ..Self::testnet()
        }
    }

    /// The parameters of the network with `chain_id`: mainnet's for the
    /// mainnet chain id, testnet's for every other, with the epoch and the
    /// checkpoint interval of the chain's own consensus profile, so the
    /// lane A key window, the checkpoint subjects and the lane flags of the
    /// headers all count the same checkpoints.
    #[must_use]
    pub fn for_chain(chain_id: u64) -> Self {
        let base = if chain_id
            == crate::core::chain_config::Network::Mainnet
                .chain_id()
                .value()
        {
            Self::mainnet()
        } else {
            Self::testnet()
        };
        Self {
            epoch_slots: crate::core::chain_config::epoch_len_for_chain_id(chain_id),
            checkpoint_blocks: crate::core::chain_config::finality_checkpoint_interval_for_chain_id(
                chain_id,
            ),
            ..base
        }
    }

    /// The BPQS row lane A keys use on the network with `chain_id`: the
    /// production row on testnet and mainnet, the test row on every other
    /// (devnet and test chains, where a key must be generated in
    /// milliseconds).
    #[must_use]
    pub fn lane_a_row(chain_id: u64) -> crate::consensus::ldf::sig::BpqsRow {
        use crate::core::chain_config::Network;
        if chain_id == Network::Mainnet.chain_id().value()
            || chain_id == Network::Testnet.chain_id().value()
        {
            crate::consensus::ldf::sig::BpqsRow::L5
        } else {
            crate::consensus::ldf::sig::BpqsRow::TestFast
        }
    }

    /// Blocks per lane A BPQS epoch: one checkpoint, so each checkpoint
    /// height has its own one-time key.
    #[must_use]
    pub const fn lane_a_window(&self) -> u64 {
        self.checkpoint_blocks
    }

    /// Committee seats for a work lane of `members` members:
    /// `min(work_committee_seats, 2 × members)`, and at least
    /// `min(work_committee_min_seats, 2 × members)`.
    #[must_use]
    pub fn committee_seats(&self, members: usize) -> u32 {
        let cap = u32::try_from(members)
            .unwrap_or(u32::MAX)
            .saturating_mul(WORK_SEATS_PER_VALIDATOR);
        self.work_committee_seats
            .min(cap)
            .max(self.work_committee_min_seats.min(cap))
    }

    /// Whether `height` is a checkpoint height.
    #[must_use]
    pub const fn is_checkpoint(&self, height: u64) -> bool {
        self.checkpoint_blocks > 0 && height % self.checkpoint_blocks == 0
    }

    /// Whether `height` is a deep lock height.
    #[must_use]
    pub const fn is_deep_lock(&self, height: u64) -> bool {
        self.deep_lock_interval > 0 && height > 0 && height % self.deep_lock_interval == 0
    }

    /// Blocks per epoch.
    #[must_use]
    pub const fn epoch_blocks(&self) -> u64 {
        self.epoch_slots
    }

    /// Whether `height` is the last checkpoint block of its epoch, the block
    /// that carries the next epoch's set commitments.
    #[must_use]
    pub const fn is_epoch_last_checkpoint(&self, height: u64) -> bool {
        let e = self.epoch_blocks();
        e > 0
            && (height + self.checkpoint_blocks) % e < self.checkpoint_blocks
            && self.is_checkpoint(height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_deep_lock_interval_is_an_hour_and_a_multiple_of_the_epoch() {
        let t = LdfParams::testnet();
        let m = LdfParams::mainnet();
        assert_eq!(t.deep_lock_interval, 1_200);
        assert_eq!(m.deep_lock_interval, 600);
        assert_eq!(t.deep_lock_interval % t.epoch_blocks(), 0);
        assert_eq!(m.deep_lock_interval % m.epoch_blocks(), 0);
        assert_eq!(t.deep_lock_interval % t.checkpoint_blocks, 0);
    }

    #[test]
    fn committee_seats_follow_the_lane_size() {
        let t = LdfParams::testnet();
        assert_eq!(t.committee_seats(8), 16);
        assert_eq!(t.committee_seats(10), 20);
        assert_eq!(t.committee_seats(100), 32);
        assert_eq!(t.committee_seats(4), 8);
    }

    #[test]
    fn the_last_checkpoint_of_an_epoch_is_found() {
        let t = LdfParams::testnet();
        assert!(t.is_epoch_last_checkpoint(45));
        assert!(!t.is_epoch_last_checkpoint(40));
        assert!(!t.is_epoch_last_checkpoint(46));
        assert!(t.is_epoch_last_checkpoint(95));
    }
}
