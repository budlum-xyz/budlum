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
//!
//! The genesis file is where a chain's set comes from: its `ldf` section, or
//! the chain's profile above when the file names none. Building the genesis
//! state declares the set ([`LdfParams::declare`]) and every consensus path
//! reads it back through [`LdfParams::for_chain`]; nothing on those paths
//! names a number of its own.

use std::collections::BTreeMap;
use std::sync::{OnceLock, PoisonError, RwLock};

use serde::{Deserialize, Serialize};

/// Seats one work-lane member can hold in the committee.
pub const WORK_SEATS_PER_VALIDATOR: u32 = 2;
/// The deep lock interval in seconds.
const DEEP_LOCK_INTERVAL_SECS: u64 = 3_600;
/// Validators each lane needs at the network launch.
pub const MIN_LANE_VALIDATORS: usize = 8;

/// Checkpoints within which a checkpoint's LDF certificate digest must
/// appear in a block header. A certificate carried later is refused, and the
/// checkpoint counts as missed.
const CERTIFICATE_WINDOW_CHECKPOINTS: u64 = 2;

/// How many blocks must sit on top of a checkpoint before a node votes on it.
///
/// A block fork choice can still replace is not a checkpoint yet. A node
/// signs one hash per height - a second signature for another hash at the
/// same height is exactly the double vote the slasher exists for - so a vote
/// for a block a reorg then replaces leaves the round holding a hash nobody
/// else has, and the guard correctly refuses to sign the new one: the round
/// starves while the chain runs. Four blocks is two devnet checkpoint
/// intervals: long enough that a fork has been resolved, short enough that
/// the vote still lands in the first seconds of the round.
pub(crate) const FINALITY_VOTE_DEPTH: u64 = 4;

/// Whether `chain_id` names a development chain: any chain but testnet and
/// mainnet. The leak may run unwitnessed there and nowhere else.
#[must_use]
pub fn is_dev_chain(chain_id: u64) -> bool {
    !crate::core::chain_config::Network::from_chain_id(chain_id)
        .is_some_and(|network| network.is_public_network())
}

/// The sets the genesis of each chain declared on this node.
fn declared() -> &'static RwLock<BTreeMap<u64, LdfParams>> {
    static DECLARED: OnceLock<RwLock<BTreeMap<u64, LdfParams>>> = OnceLock::new();
    DECLARED.get_or_init(|| RwLock::new(BTreeMap::new()))
}

/// The least witnessed leak start a network may run (guardrail 9).
const MIN_LEAK_START_CHECKPOINTS: u64 = 240;
/// The least witnessed leak span a network may run (guardrail 9).
const MIN_LEAK_SPAN_CHECKPOINTS: u64 = 240;
/// The least return run a network may run (guardrail 9).
const MIN_RETURN_CHECKPOINTS: u64 = 16;
/// The least fallback gap a network may run (guardrail 9).
const MIN_FALLBACK_GAP_SLOTS: u64 = 10;

const fn default_leak_span() -> u64 {
    LdfParams::testnet().leak_span_checkpoints
}

const fn default_return() -> u64 {
    LdfParams::testnet().return_checkpoints
}

const fn default_fallback_gap() -> u64 {
    LdfParams::testnet().fallback_gap_slots
}

const fn default_leak_requires_witness() -> bool {
    true
}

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
    /// Witnessed checkpoints without a quorum before the absent weight
    /// starts to leak (at least `MIN_LEAK_START_CHECKPOINTS`).
    pub leak_start_checkpoints: u64,
    /// Witnessed checkpoints over which an absent member's weight melts to
    /// zero (at least `MIN_LEAK_SPAN_CHECKPOINTS`). A lane still silent at
    /// `leak_start + leak_span` is `Dead`.
    #[serde(default = "default_leak_span")]
    pub leak_span_checkpoints: u64,
    /// Consecutive healthy checkpoints a returning lane shows before the
    /// chain leaves one-lane mode (at least `MIN_RETURN_CHECKPOINTS`).
    #[serde(default = "default_return")]
    pub return_checkpoints: u64,
    /// Slots without a canonical anchor after which a one-lane checkpoint
    /// falls back to waiting (at least `MIN_FALLBACK_GAP_SLOTS`).
    #[serde(default = "default_fallback_gap")]
    pub fallback_gap_slots: u64,
    /// Whether the leak counts only checkpoints an anchor of the heir
    /// witnessed. `false` is accepted on a development chain alone
    /// (guardrail 12, INV-K3).
    #[serde(default = "default_leak_requires_witness")]
    pub leak_requires_witness: bool,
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
            leak_start_checkpoints: 240,
            leak_span_checkpoints: 240,
            return_checkpoints: 16,
            fallback_gap_slots: 20,
            leak_requires_witness: true,
            deep_lock_interval: DEEP_LOCK_INTERVAL_SECS / 3,
            work_fee_share_bps: 2_500,
            work_share_of_consensus_bps: 2_500,
            echo_stale_checkpoints: 8,
            overlap_cap_bps: 3_334,
            work_echo_min_conf: 6,
            finality_policy_id: crate::consensus::global_block::FINALITY_POLICY_ID,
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
            leak_start_checkpoints: 720,
            leak_span_checkpoints: 720,
            ..Self::testnet()
        }
    }

    /// The parameters of the chain with `chain_id`: the set its genesis
    /// declared, or its profile ([`Self::profile`]) when no genesis on this
    /// node declared one.
    #[must_use]
    pub fn for_chain(chain_id: u64) -> Self {
        declared()
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&chain_id)
            .copied()
            .unwrap_or_else(|| Self::profile(chain_id))
    }

    /// Declare the set the genesis of `chain_id` names. A chain has one set:
    /// declaring it again with the same values changes nothing, and another
    /// set for the same chain is refused.
    ///
    /// # Errors
    ///
    /// The set does not stand ([`Self::validate`]) or the chain already
    /// declared another.
    pub fn declare(chain_id: u64, params: Self) -> Result<(), String> {
        params.validate(chain_id)?;
        let mut sets = declared().write().unwrap_or_else(PoisonError::into_inner);
        match sets.get(&chain_id) {
            Some(existing) if *existing != params => Err(format!(
                "chain {chain_id} already declared another set of LDF parameters"
            )),
            _ => {
                sets.insert(chain_id, params);
                Ok(())
            }
        }
    }

    /// Whether the set can run the chain with `chain_id`: the slot, epoch and
    /// checkpoint agree with the chain's block production, the committee has
    /// seats, the shares and caps are basis points, and a deep lock falls on
    /// a checkpoint.
    ///
    /// # Errors
    ///
    /// The first value that cannot stand.
    pub fn validate(&self, chain_id: u64) -> Result<(), String> {
        let profile = Self::profile(chain_id);
        if self.epoch_slots != profile.epoch_slots
            || self.checkpoint_blocks != profile.checkpoint_blocks
        {
            return Err(format!(
                "the LDF epoch ({}) and checkpoint ({}) must be the chain's own ({} and {})",
                self.epoch_slots,
                self.checkpoint_blocks,
                profile.epoch_slots,
                profile.checkpoint_blocks
            ));
        }
        if self.slot_secs == 0 || self.lock_rank_timeout_ms == 0 {
            return Err("the slot and the lock rank timeout are positive".into());
        }
        if self.work_committee_min_seats == 0
            || self.work_committee_min_seats > self.work_committee_seats
        {
            return Err(format!(
                "the committee floor ({}) is between 1 and the seat count ({})",
                self.work_committee_min_seats, self.work_committee_seats
            ));
        }
        if self.max_lock_ranks == 0 || self.provisional_min_round == 0 {
            return Err("a block has at least one lock rank and one locked round".into());
        }
        // No validity proof of history exists yet, so the evidence mode is
        // `Open` and the deep lock records are the only history check: they
        // cannot be switched off.
        crate::core::constitution::guard::check_deep_lock_and_evidence(
            self.deep_lock_interval > 0,
            crate::core::constitution::guard::EvidenceMode::Open,
        )
        .map_err(|violation| violation.to_string())?;
        if !self
            .deep_lock_interval
            .is_multiple_of(self.checkpoint_blocks.max(1))
        {
            return Err(format!(
                "the deep lock interval ({}) is a positive multiple of the checkpoint ({})",
                self.deep_lock_interval, self.checkpoint_blocks
            ));
        }
        for (name, bps) in [
            ("work fee share", self.work_fee_share_bps),
            ("work share of consensus", self.work_share_of_consensus_bps),
            ("overlap cap", self.overlap_cap_bps),
        ] {
            crate::core::constitution::guard::check_bounds(name, u64::from(bps), 0, 10_000)
                .map_err(|violation| violation.to_string())?;
        }
        if self.echo_stale_checkpoints == 0 {
            return Err("the stale bound is positive".into());
        }
        for (name, value, least) in [
            (
                "leak_start_checkpoints",
                self.leak_start_checkpoints,
                MIN_LEAK_START_CHECKPOINTS,
            ),
            (
                "leak_span_checkpoints",
                self.leak_span_checkpoints,
                MIN_LEAK_SPAN_CHECKPOINTS,
            ),
            (
                "return_checkpoints",
                self.return_checkpoints,
                MIN_RETURN_CHECKPOINTS,
            ),
            (
                "fallback_gap_slots",
                self.fallback_gap_slots,
                MIN_FALLBACK_GAP_SLOTS,
            ),
        ] {
            crate::core::constitution::guard::check_bounds(name, value, least, u64::MAX)
                .map_err(|violation| violation.to_string())?;
        }
        crate::core::constitution::guard::check_leak_witnessed(
            is_dev_chain(chain_id),
            self.leak_requires_witness,
        )
        .map_err(|violation| violation.to_string())?;
        if self.finality_policy_id != profile.finality_policy_id {
            return Err("the finality policy id is the one the headers carry".into());
        }
        Ok(())
    }

    /// The profile of the network with `chain_id`: mainnet's for the
    /// mainnet chain id, testnet's for every other, with the epoch and the
    /// checkpoint interval of the chain's own consensus profile, so the
    /// lane A key window, the checkpoint subjects and the lane flags of the
    /// headers all count the same checkpoints. A genesis that names no set
    /// runs on it.
    #[must_use]
    pub fn profile(chain_id: u64) -> Self {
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
            leak_requires_witness: !is_dev_chain(chain_id),
            ..base
        }
    }

    /// The live members a lane must count in every certificate on the network
    /// with `chain_id` (INV-K2): [`MIN_LANE_VALIDATORS`] on testnet and
    /// mainnet, where a lane of fewer members is never counted, and one on a
    /// development or test chain, whose sets are small by design.
    #[must_use]
    pub fn min_live_lane_members(chain_id: u64) -> usize {
        if Self::lane_a_row(chain_id).is_production() {
            MIN_LANE_VALIDATORS
        } else {
            1
        }
    }

    /// The BUDL row lane A keys use on the network with `chain_id`: the
    /// hardened W=256 production row `BUDL2_L5_W8` (2^20 leaves, 2^19 slots
    /// an era) on testnet and mainnet, the test row on every other (devnet
    /// and test chains, where a key must be generated in milliseconds).
    #[must_use]
    pub fn lane_a_row(chain_id: u64) -> crate::consensus::ldf::sig::BudlRow {
        use crate::core::chain_config::Network;
        if chain_id == Network::Mainnet.chain_id().value()
            || chain_id == Network::Testnet.chain_id().value()
        {
            crate::consensus::ldf::sig::BudlRow::L5W8
        } else {
            crate::consensus::ldf::sig::BudlRow::TestFast
        }
    }

    /// Blocks per lane A BUDL epoch on the network with `chain_id`. One on
    /// testnet and mainnet: every block height is a slot with its own pair of
    /// leaves, one for the block and one for finality
    /// ([`LaneKey::is_production`]). One checkpoint on every other chain,
    /// whose test row holds sixteen leaves.
    ///
    /// [`LaneKey::is_production`]: crate::consensus::ldf::sig::LaneKey::is_production
    #[must_use]
    pub fn lane_a_window(chain_id: u64) -> u64 {
        if Self::lane_a_row(chain_id).is_production() {
            1
        } else {
            Self::for_chain(chain_id).checkpoint_blocks
        }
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

    /// Blocks past a checkpoint within which its certificate may stand in a
    /// header: [`CERTIFICATE_WINDOW_CHECKPOINTS`] checkpoints on testnet and
    /// mainnet. Where checkpoints come faster, as on a devnet, the votes only
    /// start [`FINALITY_VOTE_DEPTH`] blocks above one, and the block that can
    /// carry their certificate would be the first past two checkpoints: there
    /// it is one checkpoint more than the votes need.
    #[must_use]
    pub const fn certificate_window(&self) -> u64 {
        let first = FINALITY_VOTE_DEPTH + 1;
        let interval = if self.checkpoint_blocks == 0 {
            1
        } else {
            self.checkpoint_blocks
        };
        let voted = first.div_ceil(interval) + 1;
        let checkpoints = if voted > CERTIFICATE_WINDOW_CHECKPOINTS {
            voted
        } else {
            CERTIFICATE_WINDOW_CHECKPOINTS
        };
        interval.saturating_mul(checkpoints)
    }

    /// Whether `height` is a checkpoint height.
    #[must_use]
    pub const fn is_checkpoint(&self, height: u64) -> bool {
        self.checkpoint_blocks > 0 && height.is_multiple_of(self.checkpoint_blocks)
    }

    /// Whether `height` is a deep lock height.
    #[must_use]
    pub const fn is_deep_lock(&self, height: u64) -> bool {
        self.deep_lock_interval > 0 && height > 0 && height.is_multiple_of(self.deep_lock_interval)
    }

    /// Blocks per epoch.
    #[must_use]
    pub const fn epoch_blocks(&self) -> u64 {
        self.epoch_slots
    }

    /// Whether `height` is the last checkpoint block of its epoch, the block
    /// that carries the next epoch's set commitments.
    ///
    /// `height` comes from a header, so it can be any `u64`: the sum with
    /// the checkpoint interval is taken in `u128`, where it cannot wrap.
    #[must_use]
    pub const fn is_epoch_last_checkpoint(&self, height: u64) -> bool {
        let e = self.epoch_blocks();
        e > 0
            && (height as u128 + self.checkpoint_blocks as u128) % (e as u128)
                < self.checkpoint_blocks as u128
            && self.is_checkpoint(height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The votes on a checkpoint start `FINALITY_VOTE_DEPTH` blocks above it,
    /// so the first block that can carry their certificate is one more. On a
    /// devnet, with a checkpoint every two blocks, that block was already past
    /// the window: no voted certificate ever entered the chain.
    #[test]
    fn a_voted_certificate_can_still_be_carried() {
        for (chain_id, window) in [(45260, 20), (45261, 10), (45262, 8)] {
            let p = LdfParams::for_chain(chain_id);
            assert_eq!(p.certificate_window(), window);
            assert!(p.is_checkpoint(window));
            assert!(window >= FINALITY_VOTE_DEPTH + 1 + p.checkpoint_blocks);
        }
    }

    #[test]
    fn the_deep_lock_interval_is_an_hour_and_a_multiple_of_the_epoch() {
        let t = LdfParams::testnet();
        let m = LdfParams::mainnet();
        assert_eq!(t.deep_lock_interval, 1_200);
        assert_eq!(m.deep_lock_interval, 600);
        assert_eq!(t.deep_lock_interval % t.epoch_blocks(), 0);
        assert_eq!(m.deep_lock_interval % m.epoch_blocks(), 0);
        assert_eq!(t.deep_lock_interval % t.checkpoint_blocks, 0);
        assert_eq!(t.certificate_window(), 10);
    }

    /// A header's height is the sender's number. The last checkpoint of an
    /// epoch is the one `epoch - checkpoint` blocks into it; that reading must
    /// hold at the top of the height range too, where `height + checkpoint`
    /// no longer fits in a `u64`.
    #[test]
    fn the_epoch_last_checkpoint_reads_a_height_at_the_top_of_the_range() {
        for p in [LdfParams::testnet(), LdfParams::mainnet()] {
            let (cb, e) = (p.checkpoint_blocks, p.epoch_blocks());
            assert_eq!(e % cb, 0, "an epoch holds whole checkpoint windows");
            assert!(p.is_epoch_last_checkpoint(e - cb));
            assert!(!p.is_epoch_last_checkpoint(e));
            let top = u64::MAX - u64::MAX % cb;
            let mut checkpoints = 0;
            for height in (top - 2 * e..=top).step_by(usize::try_from(cb).expect("small")) {
                checkpoints += 1;
                assert_eq!(
                    p.is_epoch_last_checkpoint(height),
                    height % e == e - cb,
                    "height {height}"
                );
            }
            assert!(checkpoints > 2);
            for height in [u64::MAX, u64::MAX - 1] {
                assert_eq!(
                    p.is_epoch_last_checkpoint(height),
                    p.is_checkpoint(height) && height % e == e - cb
                );
            }
        }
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
    fn the_set_a_genesis_declares_is_what_every_consensus_path_reads() {
        // A chain id no other test declares.
        let chain = 7_770_001;
        let profile = LdfParams::profile(chain);
        assert_eq!(LdfParams::for_chain(chain), profile);
        let set = LdfParams {
            work_committee_seats: 24,
            overlap_cap_bps: 2_000,
            work_echo_min_conf: 10,
            ..profile
        };
        assert_eq!(LdfParams::declare(chain, set), Ok(()));
        assert_eq!(LdfParams::for_chain(chain), set);
        // The same set again changes nothing; another set is refused.
        assert_eq!(LdfParams::declare(chain, set), Ok(()));
        assert!(LdfParams::declare(chain, profile).is_err());
        assert_eq!(LdfParams::for_chain(chain), set);
        // Another chain keeps its own profile.
        assert_eq!(
            LdfParams::for_chain(chain + 1),
            LdfParams::profile(chain + 1)
        );
    }

    #[test]
    fn a_set_that_cannot_run_the_chain_is_refused() {
        let chain = 7_770_002;
        let profile = LdfParams::profile(chain);
        assert_eq!(profile.validate(chain), Ok(()));
        let broken = [
            LdfParams {
                checkpoint_blocks: profile.checkpoint_blocks + 1,
                ..profile
            },
            LdfParams {
                work_committee_min_seats: profile.work_committee_seats + 1,
                ..profile
            },
            LdfParams {
                max_lock_ranks: 0,
                ..profile
            },
            LdfParams {
                deep_lock_interval: profile.checkpoint_blocks * 3 + 1,
                ..profile
            },
            LdfParams {
                overlap_cap_bps: 10_001,
                ..profile
            },
            LdfParams {
                echo_stale_checkpoints: 0,
                ..profile
            },
        ];
        for set in broken {
            assert!(set.validate(chain).is_err(), "{set:?}");
            assert!(LdfParams::declare(chain, set).is_err());
        }
        assert_eq!(LdfParams::for_chain(chain), profile);
    }

    #[test]
    fn params_within_coded_bounds() {
        use crate::core::chain_config::Network;
        for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let chain = network.chain_id().value();
            let profile = LdfParams::profile(chain);
            assert_eq!(profile.validate(chain), Ok(()), "{network}");
            assert!(profile.leak_start_checkpoints >= MIN_LEAK_START_CHECKPOINTS);
            assert!(profile.leak_span_checkpoints >= MIN_LEAK_SPAN_CHECKPOINTS);
            assert!(profile.return_checkpoints >= MIN_RETURN_CHECKPOINTS);
            assert!(profile.fallback_gap_slots >= MIN_FALLBACK_GAP_SLOTS);
        }
        // The directive's table: testnet 240/240/16/20, mainnet 720/720/16/20.
        let testnet = LdfParams::profile(Network::Testnet.chain_id().value());
        let mainnet = LdfParams::profile(Network::Mainnet.chain_id().value());
        assert_eq!(
            (
                testnet.leak_start_checkpoints,
                testnet.leak_span_checkpoints,
                testnet.return_checkpoints,
                testnet.fallback_gap_slots
            ),
            (240, 240, 16, 20)
        );
        assert_eq!(
            (
                mainnet.leak_start_checkpoints,
                mainnet.leak_span_checkpoints,
                mainnet.return_checkpoints,
                mainnet.fallback_gap_slots
            ),
            (720, 720, 16, 20)
        );
        // One below each bound is refused, on every chain.
        let chain = 7_770_003;
        let profile = LdfParams::profile(chain);
        for set in [
            LdfParams {
                leak_start_checkpoints: MIN_LEAK_START_CHECKPOINTS - 1,
                ..profile
            },
            LdfParams {
                leak_span_checkpoints: MIN_LEAK_SPAN_CHECKPOINTS - 1,
                ..profile
            },
            LdfParams {
                return_checkpoints: MIN_RETURN_CHECKPOINTS - 1,
                ..profile
            },
            LdfParams {
                fallback_gap_slots: MIN_FALLBACK_GAP_SLOTS - 1,
                ..profile
            },
        ] {
            assert!(set.validate(chain).is_err(), "{set:?}");
            assert!(LdfParams::declare(chain, set).is_err());
        }
    }

    #[test]
    fn unwitnessed_leak_only_on_devnet() {
        use crate::core::chain_config::Network;
        for network in [Network::Mainnet, Network::Testnet] {
            let chain = network.chain_id().value();
            let profile = LdfParams::profile(chain);
            assert!(profile.leak_requires_witness, "{network}");
            let unwitnessed = LdfParams {
                leak_requires_witness: false,
                ..profile
            };
            let refusal = unwitnessed.validate(chain).unwrap_err();
            assert!(refusal.contains("LeakNeedsWitness"), "{refusal}");
        }
        let devnet = Network::Devnet.chain_id().value();
        let profile = LdfParams::profile(devnet);
        assert!(!profile.leak_requires_witness);
        assert_eq!(profile.validate(devnet), Ok(()));
        // A genesis file written before the field existed reads `true`.
        let mut json = serde_json::to_value(LdfParams::testnet()).unwrap();
        json.as_object_mut()
            .unwrap()
            .remove("leak_requires_witness");
        let read: LdfParams = serde_json::from_value(json).unwrap();
        assert!(read.leak_requires_witness);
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
