//! The B.U.D. parameters a chain runs with.
//!
//! One set, [`BudParams`], carries every number the storage state machine
//! reads: size limits, the fee schedule, audit windows and loss times,
//! placement bounds and the repair space. It comes from the genesis file
//! (`bud` in the genesis config) and changes only through a passed
//! governance proposal, which needs two thirds of each lane on its own and
//! LDF finality. No consensus path reads a built-in default.
//!
//! Durations are written in seconds and turned into epochs by one helper,
//! [`BudParams::epochs_for`]. The epoch length is not a parameter: it is the
//! slot duration times the slots per epoch, read from the genesis file, so a
//! chain with a different epoch keeps the same wall-clock windows.

use super::fees::FeeParams;
use super::limits::BudLimits;
use serde::{Deserialize, Serialize};

/// Seconds in a day: the pricing day of the fee schedule.
const DAY_SECS: u64 = 86_400;

/// Seconds per epoch on the public testnet: 3-second slots, 50 per epoch.
/// Only the testnet set reads it; a chain's own length comes from its
/// genesis file.
pub const TESTNET_EPOCH_SECS: u64 = 150;

///
/// Audit windows and loss times, in seconds, and audit rates, in ppm.
///
/// Convenience: the type of `BudParams::audit`, which `audit_epochs` reads for
/// `src/bud/registry.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTimes {
    /// How long a Full holder has to answer an audit.
    pub full_window_secs: u64,
    /// How long a Mobile holder has to answer an audit.
    pub mobile_window_secs: u64,
    /// How long a Full holder may stay unseen before its shares are lost.
    pub full_loss_secs: u64,
    /// How long a Mobile holder may stay unseen before its shares are lost.
    pub mobile_loss_secs: u64,
    /// Per-epoch audit probability of a Full holder, in ppm.
    pub full_ppm: u32,
    /// Per-epoch audit probability of a Mobile holder, in ppm.
    pub mobile_ppm: u32,
    /// Segments drawn for an audit each epoch, in proportion to the symbols
    /// they place. Read by custody rule 2, as every field below.
    #[serde(default = "AuditTimes::segments_per_epoch_default")]
    pub segments_per_epoch: u32,
    /// The share of a drawn segment's Mobile holders that is audited, in ppm.
    #[serde(default = "AuditTimes::mobile_sample_ppm_default")]
    pub mobile_sample_ppm: u32,
    /// What a requested audit costs for each holder of the segment, in atoms.
    #[serde(default = "AuditTimes::request_fee_default")]
    pub request_fee: u64,
    /// How far back a holder's score looks.
    #[serde(default = "AuditTimes::score_window_secs_default")]
    pub score_window_secs: u64,
    /// Extra audits an epoch opens for a holder whose score is not whole.
    #[serde(default = "AuditTimes::escalation_audits_default")]
    pub escalation_audits: u32,
    /// Audits a score needs before it can lose a holder everywhere.
    #[serde(default = "AuditTimes::score_min_asked_default")]
    pub score_min_asked: u32,
    /// The score below which a holder is lost in every object, in ppm.
    #[serde(default = "AuditTimes::score_floor_ppm_default")]
    pub score_floor_ppm: u32,
    /// Shares a holder lost everywhere proves to come back.
    #[serde(default = "AuditTimes::reclaim_challenges_default")]
    pub reclaim_challenges: u32,
    /// How hard a miss cuts the reward: a holder that misses one audit in a
    /// hundred loses this many hundredths of it.
    #[serde(default = "AuditTimes::miss_weight_default")]
    pub miss_weight: u32,
    /// Taken from a lost holder's waiting rewards on top of what it forfeits
    /// to the repairer, in ppm of that, for the Custody Endowment.
    #[serde(default = "AuditTimes::loss_penalty_ppm_default")]
    pub loss_penalty_ppm: u32,
}

impl AuditTimes {
    const fn segments_per_epoch_default() -> u32 {
        4
    }
    const fn mobile_sample_ppm_default() -> u32 {
        125_000
    }
    const fn request_fee_default() -> u64 {
        1_000
    }
    const fn score_window_secs_default() -> u64 {
        DAY_SECS
    }
    const fn escalation_audits_default() -> u32 {
        8
    }
    const fn score_min_asked_default() -> u32 {
        64
    }
    const fn score_floor_ppm_default() -> u32 {
        900_000
    }
    const fn reclaim_challenges_default() -> u32 {
        16
    }
    const fn miss_weight_default() -> u32 {
        10
    }
    const fn loss_penalty_ppm_default() -> u32 {
        0
    }
}

/// Placement bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementParams {
    /// Fewest Full holders a registration needs; below it the record is
    /// refused.
    pub min_full_holders: u32,
    /// Most Full holders one segment is spread over.
    pub max_full_holders: u32,
    /// Most Mobile holders one segment is spread over.
    pub max_mobile_holders: u32,
    /// The placement of a record registered in epoch `e` uses the seed of
    /// epoch `e + seed_lag_epochs`. The epoch seed is derived from reveals two
    /// epochs back, so a lag of three keeps the holders unknown when the
    /// uploader picks the content.
    pub seed_lag_epochs: u64,
    /// How long a holder has to acknowledge a share it was assigned.
    pub ack_deadline_secs: u64,
    /// How full the network may be filled, in ppm of its capacity: a
    /// registration that would take the live object bytes above this share
    /// of what the Full custodians can hold is refused.
    #[serde(default = "default_capacity_fill_ppm")]
    pub capacity_fill_ppm: u32,
    /// The holders each durability class lets go, in ppm of the segment's
    /// Full holders: Kale, Denge, Yalin. Read by placement rule 2.
    #[serde(default = "default_class_fault_ppm")]
    pub class_fault_ppm: [u32; 3],
    /// Extra Mobile symbols a Kale segment takes, in ppm of its source
    /// symbols. Read by placement rule 2.
    #[serde(default = "default_mobile_extra_ppm")]
    pub mobile_extra_ppm: u32,
}

const fn default_capacity_fill_ppm() -> u32 {
    800_000
}

const fn default_class_fault_ppm() -> [u32; 3] {
    [333_333, 200_000, 125_000]
}

const fn default_mobile_extra_ppm() -> u32 {
    500_000
}

/// The epoch each rule that changes consensus opens in. `None` is closed,
/// so a genesis file written before a rule existed runs without it. A new
/// chain opens them at epoch 0; a running one through governance, once: a
/// rule that is set is never set again.
///
/// Convenience: the type of `BudParams::activation`; `src/bud/registry.rs`
/// reads it through the `_at` functions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activation {
    /// Durability classes, uneven shares, the domain bound, repairs in the
    /// lost share's own range, fees and capacity by placed bytes.
    #[serde(default)]
    pub custody_rule_2: Option<u64>,
    /// Codec 29, the QR video: an object that names the public contents it
    /// was laid down on, and the share of its fee they take.
    #[serde(default)]
    pub qrv_rule_1: Option<u64>,
    /// `SetPointer`: an account's named pointer to the latest of a row of
    /// objects.
    #[serde(default)]
    pub pointer_1: Option<u64>,
    /// Blind storage tickets and the registration of sealed volumes.
    #[serde(default)]
    pub sealed_tickets: Option<u64>,
    /// Moves of sealed NFTs and their way out onto the chain.
    #[serde(default)]
    pub sealed_moves: Option<u64>,
    /// Lanes and relay meters: messages without a signature, sealed by the
    /// network's hour.
    #[serde(default)]
    pub data_lanes: Option<u64>,
    /// Volume owners behind a chain of keys instead of an account.
    #[serde(default)]
    pub lane_owners: Option<u64>,
}

impl Activation {
    /// Every rule open from the first epoch: what a new chain is born with.
    pub const OPEN: Self = Self {
        custody_rule_2: Some(0),
        qrv_rule_1: Some(0),
        pointer_1: Some(0),
        sealed_tickets: Some(0),
        sealed_moves: Some(0),
        data_lanes: Some(0),
        lane_owners: Some(0),
    };
}

/// What blind tickets cost when the first season opens; the validators'
/// votes move the price from one season to the next.
///
/// Convenience: the type of `BudParams::tickets`; `src/bud/registry/blind.rs`
/// reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketParams {
    /// Atoms to carry a terabyte once.
    pub carry_tb: u64,
    /// Atoms to keep a sealed terabyte for a month.
    pub keep_tb_month: u64,
    /// Lanes the network's blocks have room for: the words of an hour.
    pub lane_places: u64,
}

impl TicketParams {
    /// The public testnet: keeping is priced as [`FeeParams`] price the
    /// placed bytes of a sealed object, carrying at a fifth of it. A block
    /// of three seconds takes 13 333 words.
    pub const TESTNET: Self = Self {
        carry_tb: 23_200_000,
        keep_tb_month: 116_000_000,
        lane_places: 15_999_600,
    };
}

impl Default for TicketParams {
    fn default() -> Self {
        Self::TESTNET
    }
}

/// What happens to an object others stand on when its owner deletes it or
/// burns its last NFT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RetireMode {
    /// Ownership passes to a successor drawn from those standing on the
    /// object; nothing is re-encoded.
    #[default]
    Handover,
    /// Each dependent is re-encoded onto a successor base and the base
    /// retires through attested moves.
    Rebase,
}

/// The reference rules: how a base retires and how many may stand on it.
///
/// Convenience: read as `BudParams::reference` by `src/bud/registry/maps.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceParams {
    /// How a base others stand on retires.
    pub retire_mode: RetireMode,
    /// Most dependents one foreign base takes.
    pub max_dependents: u32,
}

impl ReferenceParams {
    /// The public testnet's reference rules.
    pub const TESTNET: Self = Self {
        retire_mode: RetireMode::Handover,
        max_dependents: 65_536,
    };
}

impl Default for ReferenceParams {
    fn default() -> Self {
        Self::TESTNET
    }
}

/// What a QR video may lean on.
///
/// Convenience: read as `BudParams::refs` by `src/bud/registry/films.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefParams {
    /// Most sources one video names.
    pub max_refs: u32,
    /// A cold reader fetches at most so many times the content's length of
    /// what the video leans on, near and far.
    pub read_budget_x: u32,
    /// And never less than this, so a small content may lean on a large one.
    pub read_budget_min: u64,
    /// The longest row of videos each leaning on the one before.
    pub chain_max_differences: u32,
}

impl RefParams {
    /// The public testnet's numbers.
    pub const TESTNET: Self = Self {
        max_refs: 16,
        read_budget_x: 4,
        read_budget_min: 64 << 20,
        chain_max_differences: 63,
    };

    /// What a content of `content_len` bytes may make a cold reader fetch.
    #[must_use]
    pub const fn read_budget(&self, content_len: u64) -> u64 {
        let times = content_len.saturating_mul(self.read_budget_x as u64);
        if times > self.read_budget_min {
            times
        } else {
            self.read_budget_min
        }
    }
}

/// How a public object is replaced by a shorter one of the same content.
///
/// Convenience: read as `BudParams::reencode` by `src/bud/registry/reencode.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReencodeParams {
    /// Where the saved fee goes, in ppm: the object's lifetime, the
    /// proposer, the Network Security Pool.
    pub split_ppm: [u32; 3],
    /// Members that open the new object.
    pub committee_size: u32,
    /// Votes that decide.
    pub committee_quorum: u32,
    /// Consensus domains the members come from, at least.
    pub committee_domains: u32,
    /// The bond, in times the new object's storage fee.
    pub bond_x: u32,
    /// Epochs a committee has to vote.
    pub challenge_epochs: u64,
    /// Epochs the old object stays after the new one is accepted.
    pub probation_epochs: u64,
}

impl ReencodeParams {
    /// The public testnet's numbers.
    pub const TESTNET: Self = Self {
        split_ppm: [500_000, 400_000, 100_000],
        committee_size: 8,
        committee_quorum: 6,
        committee_domains: 3,
        bond_x: 2,
        challenge_epochs: DAY_SECS / TESTNET_EPOCH_SECS,
        probation_epochs: 7 * DAY_SECS / TESTNET_EPOCH_SECS,
    };
}

impl Default for ReencodeParams {
    fn default() -> Self {
        Self::TESTNET
    }
}

impl Default for RefParams {
    fn default() -> Self {
        Self::TESTNET
    }
}

/// The rules of party-held records: sessions whose bytes live only on the
/// parties' own nodes.
///
/// Convenience: read as `BudParams::party` by `src/bud/registry/party_records.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartyParams {
    /// Most parties one session or record names.
    pub max_parties: u32,
    /// Most party records one account takes part in.
    pub max_records_per_account: u32,
    /// How long a party record waits for every party to confirm it.
    pub pending_secs: u64,
}

impl PartyParams {
    /// The public testnet's party rules.
    pub const TESTNET: Self = Self {
        max_parties: 8,
        max_records_per_account: 4_096,
        pending_secs: DAY_SECS,
    };
}

impl Default for PartyParams {
    fn default() -> Self {
        Self::TESTNET
    }
}

///
/// The repair space.
///
/// Convenience: the type of `BudParams::repair`; `crates/bud-core/src/pipeline.rs` reads its space
/// multiplier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairParams {
    /// The uploader commits `space_multiplier * k` symbols of every segment
    /// (`E_max`). The first placement takes the start of that space, repairs
    /// take fresh symbols from the rest.
    pub space_multiplier: u32,
    /// Probability that a finished repair batch is audited, in ppm.
    pub repair_audit_ppm: u32,
    /// Objects one epoch step visits to renew the shares of holders lost
    /// everywhere. Read by custody rule 2.
    #[serde(default = "default_sweep_objects")]
    pub sweep_objects_per_epoch: u32,
}

const fn default_sweep_objects() -> u32 {
    1_000
}

///
/// How long retired records stay in state, and how many a validator may
/// hold. Each bounds a set that would otherwise grow with every event ever
/// recorded.
///
/// Convenience: the type of `BudParams::retention`; `src/bud/registry.rs` reads its decline
/// cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionParams {
    /// How long a paid view receipt is kept after payment. A receipt
    /// authorizes one decode; one never presented inside this time is
    /// dropped.
    pub paid_view_secs: u64,
    /// How long an `Expired` or `OwnerDeleted` tombstone is kept before it
    /// is pruned. Neither blocks a new upload of the same content; a
    /// takedown tombstone is kept until governance lifts it.
    pub tombstone_secs: u64,
    /// How long a validator's decline of a content id lasts.
    pub decline_secs: u64,
    /// The most declines one validator may hold at once.
    pub max_declines_per_validator: u32,
}

impl RetentionParams {
    /// The public testnet's retention.
    pub const TESTNET: Self = Self {
        paid_view_secs: 30 * DAY_SECS,
        tombstone_secs: 30 * DAY_SECS,
        decline_secs: 365 * DAY_SECS,
        max_declines_per_validator: 1024,
    };
}

impl Default for RetentionParams {
    fn default() -> Self {
        Self::TESTNET
    }
}

/// Every parameter of the B.U.D. state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudParams {
    /// Size and lifetime limits.
    pub limits: BudLimits,
    /// The storage fee schedule. Its `epochs_per_day` is not read: the
    /// effective schedule ([`BudParams::fee_schedule`]) derives it from the
    /// epoch length, and [`BudParams::with_epoch_secs`] stores the same.
    pub fees: FeeParams,
    /// Audit windows and loss times.
    pub audit: AuditTimes,
    /// Placement bounds.
    pub placement: PlacementParams,
    /// Repair space.
    pub repair: RepairParams,
    /// Retention of retired records. A genesis file written before the group
    /// existed starts with the testnet values.
    #[serde(default)]
    pub retention: RetentionParams,
    /// The reference rules (retirement and dependents).
    #[serde(default)]
    pub reference: ReferenceParams,
    /// What a QR video may lean on.
    #[serde(default)]
    pub refs: RefParams,
    /// How a public object is replaced by a shorter one.
    #[serde(default)]
    pub reencode: ReencodeParams,
    /// Party-held record rules.
    #[serde(default)]
    pub party: PartyParams,
    /// What blind tickets cost at first.
    #[serde(default)]
    pub tickets: TicketParams,
    /// When each later rule opens.
    #[serde(default)]
    pub activation: Activation,
    /// Seconds per epoch: slot duration times slots per epoch, from the
    /// genesis file. Not a governance key.
    pub epoch_secs: u64,
}

///
/// Audit windows and loss times converted to epochs.
///
/// Convenience: what `audit_epochs` returns; `src/bud/registry.rs` draws audits with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEpochs {
    /// Full answer window.
    pub full_window: u64,
    /// Mobile answer window.
    pub mobile_window: u64,
    /// Full loss time.
    pub full_loss: u64,
    /// Mobile loss time.
    pub mobile_loss: u64,
    /// Full audit probability.
    pub full_ppm: u32,
    /// Mobile audit probability.
    pub mobile_ppm: u32,
}

/// The governance keys of the B.U.D. parameters, each `bud.<group>.<field>`.
pub const BUD_GOVERNANCE_KEYS: &[&str] = &[
    "bud.limits.max_object_bytes",
    "bud.limits.volume_member_max_bytes",
    "bud.limits.mobile_quota_min_bytes",
    "bud.limits.mobile_quota_max_bytes",
    "bud.fees.price_per_gib_year",
    "bud.fees.min_fee",
    "bud.fees.reference_share_ppm",
    "bud.fees.volume_member_min_fee",
    "bud.fees.surge_start_ppm",
    "bud.fees.surge_max_x100",
    "bud.audit.full_window_secs",
    "bud.audit.mobile_window_secs",
    "bud.audit.full_loss_secs",
    "bud.audit.mobile_loss_secs",
    "bud.audit.full_ppm",
    "bud.audit.mobile_ppm",
    "bud.audit.segments_per_epoch",
    "bud.audit.mobile_sample_ppm",
    "bud.audit.request_fee",
    "bud.audit.score_window_secs",
    "bud.audit.escalation_audits",
    "bud.audit.score_min_asked",
    "bud.audit.score_floor_ppm",
    "bud.audit.reclaim_challenges",
    "bud.audit.miss_weight",
    "bud.audit.loss_penalty_ppm",
    "bud.placement.min_full_holders",
    "bud.placement.max_full_holders",
    "bud.placement.max_mobile_holders",
    "bud.placement.ack_deadline_secs",
    "bud.placement.capacity_fill_ppm",
    "bud.placement.class_fault_ppm",
    "bud.placement.mobile_extra_ppm",
    "bud.repair.space_multiplier",
    "bud.repair.repair_audit_ppm",
    "bud.repair.sweep_objects_per_epoch",
    "bud.retention.paid_view_secs",
    "bud.retention.tombstone_secs",
    "bud.retention.decline_secs",
    "bud.retention.max_declines_per_validator",
    "bud.reference.retire_mode",
    "bud.reference.max_dependents",
    "bud.refs.max_refs",
    "bud.refs.read_budget_x",
    "bud.refs.read_budget_min",
    "bud.refs.chain_max_differences",
    "bud.reencode.split_ppm",
    "bud.reencode.committee_size",
    "bud.reencode.committee_quorum",
    "bud.reencode.committee_domains",
    "bud.reencode.bond_x",
    "bud.reencode.challenge_epochs",
    "bud.reencode.probation_epochs",
    "bud.party.max_parties",
    "bud.party.max_records_per_account",
    "bud.party.pending_secs",
    "bud.activation.custody_rule_2",
    "bud.activation.qrv_rule_1",
    "bud.tickets.lane_places",
    "bud.activation.pointer_1",
    "bud.activation.sealed_tickets",
    "bud.activation.sealed_moves",
    "bud.activation.data_lanes",
    "bud.activation.lane_owners",
];

/// Whether a rule set to open at `from` is open at `epoch`.
const fn come(from: Option<u64>, epoch: u64) -> bool {
    match from {
        Some(from) => epoch >= from,
        None => false,
    }
}

impl BudParams {
    /// The parameters of the public testnet: 3-second slots, 50 slots per
    /// epoch. A genesis file that names no `bud` set starts with these, its
    /// epoch length taken from its own slots. Every later rule is closed
    /// here; the genesis files open them ([`Self::NEW_CHAIN`]).
    pub const TESTNET: Self = Self {
        limits: BudLimits::TESTNET,
        fees: FeeParams::TESTNET,
        audit: AuditTimes {
            full_window_secs: 2 * 3600,
            mobile_window_secs: 24 * 3600,
            full_loss_secs: DAY_SECS,
            mobile_loss_secs: 7 * DAY_SECS,
            full_ppm: super::custody::FULL_AUDIT_PPM,
            mobile_ppm: super::custody::MOBILE_AUDIT_PPM,
            segments_per_epoch: AuditTimes::segments_per_epoch_default(),
            mobile_sample_ppm: AuditTimes::mobile_sample_ppm_default(),
            request_fee: AuditTimes::request_fee_default(),
            score_window_secs: AuditTimes::score_window_secs_default(),
            escalation_audits: AuditTimes::escalation_audits_default(),
            score_min_asked: AuditTimes::score_min_asked_default(),
            score_floor_ppm: AuditTimes::score_floor_ppm_default(),
            reclaim_challenges: AuditTimes::reclaim_challenges_default(),
            miss_weight: AuditTimes::miss_weight_default(),
            loss_penalty_ppm: AuditTimes::loss_penalty_ppm_default(),
        },
        placement: PlacementParams {
            min_full_holders: 4,
            max_full_holders: 128,
            max_mobile_holders: 1024,
            seed_lag_epochs: 3,
            ack_deadline_secs: 30 * 60,
            capacity_fill_ppm: default_capacity_fill_ppm(),
            class_fault_ppm: default_class_fault_ppm(),
            mobile_extra_ppm: default_mobile_extra_ppm(),
        },
        repair: RepairParams {
            space_multiplier: 4,
            repair_audit_ppm: 10_000,
            sweep_objects_per_epoch: default_sweep_objects(),
        },
        retention: RetentionParams::TESTNET,
        reference: ReferenceParams::TESTNET,
        refs: RefParams::TESTNET,
        reencode: ReencodeParams::TESTNET,
        party: PartyParams::TESTNET,
        tickets: TicketParams::TESTNET,
        activation: Activation {
            custody_rule_2: None,
            qrv_rule_1: None,
            pointer_1: None,
            sealed_tickets: None,
            sealed_moves: None,
            data_lanes: None,
            lane_owners: None,
        },
        epoch_secs: TESTNET_EPOCH_SECS,
    };

    /// What a chain born today starts with: [`Self::TESTNET`] with every
    /// rule open, the network filled to 95 percent, since capacity then
    /// counts placed bytes, and twenty minutes to answer an audit.
    pub const NEW_CHAIN: Self = {
        let mut p = Self::TESTNET;
        p.activation = Activation::OPEN;
        p.placement.capacity_fill_ppm = 950_000;
        // Too short to gather a segment from the others for one symbol.
        p.audit.full_window_secs = 20 * 60;
        p
    };

    /// Whether custody rule 2 is open at `epoch`.
    #[must_use]
    pub const fn custody_rule_2_at(&self, epoch: u64) -> bool {
        come(self.activation.custody_rule_2, epoch)
    }

    /// Whether QR videos (codec 29) register at `epoch`.
    #[must_use]
    pub const fn qrv_rule_1_at(&self, epoch: u64) -> bool {
        come(self.activation.qrv_rule_1, epoch)
    }

    /// Whether `SetPointer` is taken at `epoch`.
    #[must_use]
    pub const fn pointer_1_at(&self, epoch: u64) -> bool {
        come(self.activation.pointer_1, epoch)
    }

    /// Whether blind tickets and sealed volumes are taken at `epoch`. Both
    /// are placed by rule 2.
    #[must_use]
    pub const fn sealed_tickets_at(&self, epoch: u64) -> bool {
        come(self.activation.sealed_tickets, epoch) && self.custody_rule_2_at(epoch)
    }

    /// Whether sealed NFTs move at `epoch`.
    #[must_use]
    pub const fn sealed_moves_at(&self, epoch: u64) -> bool {
        come(self.activation.sealed_moves, epoch)
    }

    /// Whether lanes and meters open at `epoch`. A blind ticket opens them.
    #[must_use]
    pub const fn data_lanes_at(&self, epoch: u64) -> bool {
        come(self.activation.data_lanes, epoch) && self.sealed_tickets_at(epoch)
    }

    /// Whether volume owners open at `epoch`. A blind ticket opens them.
    #[must_use]
    pub const fn lane_owners_at(&self, epoch: u64) -> bool {
        come(self.activation.lane_owners, epoch) && self.sealed_tickets_at(epoch)
    }

    /// Whether the blocks of `epoch` carry lane messages.
    #[must_use]
    pub const fn lanes_at(&self, epoch: u64) -> bool {
        self.data_lanes_at(epoch) || self.lane_owners_at(epoch)
    }

    /// Epochs of a ticket season, the 90 days a storing ticket pays for.
    #[must_use]
    pub const fn season_epochs(&self) -> u64 {
        self.epochs_for(90 * DAY_SECS)
    }

    /// The same parameters on a chain whose epoch lasts `epoch_secs`.
    #[must_use]
    pub const fn with_epoch_secs(mut self, epoch_secs: u64) -> Self {
        self.epoch_secs = epoch_secs;
        self.fees.epochs_per_day = self.epochs_per_day();
        self
    }

    /// This function is exposed for the tests in `src/tests/bud_custody_acceptance.rs`.
    ///
    /// Epochs covering `secs` seconds: rounded up, at least one.
    #[must_use]
    pub const fn epochs_for(&self, secs: u64) -> u64 {
        if self.epoch_secs == 0 {
            return 1;
        }
        let n = secs.div_ceil(self.epoch_secs);
        if n == 0 {
            1
        } else {
            n
        }
    }

    /// Epochs per pricing day.
    #[must_use]
    pub const fn epochs_per_day(&self) -> u64 {
        self.epochs_for(DAY_SECS)
    }

    /// The fee schedule with the pricing day in this chain's epochs.
    #[must_use]
    pub const fn fee_schedule(&self) -> FeeParams {
        FeeParams {
            price_per_gib_year: self.fees.price_per_gib_year,
            min_fee: self.fees.min_fee,
            epochs_per_day: self.epochs_per_day(),
            reference_share_ppm: self.fees.reference_share_ppm,
            volume_member_min_fee: self.fees.volume_member_min_fee,
            surge_start_ppm: self.fees.surge_start_ppm,
            surge_max_x100: self.fees.surge_max_x100,
        }
    }

    /// Audit windows and loss times in epochs.
    #[must_use]
    pub const fn audit_epochs(&self) -> AuditEpochs {
        AuditEpochs {
            full_window: self.epochs_for(self.audit.full_window_secs),
            mobile_window: self.epochs_for(self.audit.mobile_window_secs),
            full_loss: self.epochs_for(self.audit.full_loss_secs),
            mobile_loss: self.epochs_for(self.audit.mobile_loss_secs),
            full_ppm: self.audit.full_ppm,
            mobile_ppm: self.audit.mobile_ppm,
        }
    }

    /// Half the score window in epochs: a score keeps two such slices, so it
    /// slides without a row per audit.
    #[must_use]
    pub const fn score_slice_epochs(&self) -> u64 {
        let n = self.epochs_for(self.audit.score_window_secs) / 2;
        if n == 0 {
            1
        } else {
            n
        }
    }

    /// The share acknowledgment deadline in epochs.
    #[must_use]
    pub const fn ack_deadline_epochs(&self) -> u64 {
        self.epochs_for(self.placement.ack_deadline_secs)
    }

    /// The shortest lifetime a registration may carry, in epochs: long
    /// enough for the placement seed to arrive and the first holders to
    /// acknowledge (`seed_lag_epochs + ack_deadline_epochs + 1`). There is
    /// no upper bound.
    #[must_use]
    pub const fn min_lifetime_epochs(&self) -> u64 {
        self.placement
            .seed_lag_epochs
            .saturating_add(self.ack_deadline_epochs())
            .saturating_add(1)
    }

    /// How long a party record waits for every confirmation, in epochs.
    #[must_use]
    pub const fn party_pending_epochs(&self) -> u64 {
        self.epochs_for(self.party.pending_secs)
    }

    /// How long a paid view receipt is kept, in epochs.
    #[must_use]
    pub const fn paid_view_retention_epochs(&self) -> u64 {
        self.epochs_for(self.retention.paid_view_secs)
    }

    /// How long an `Expired` or `OwnerDeleted` tombstone is kept, in epochs.
    #[must_use]
    pub const fn tombstone_ttl_epochs(&self) -> u64 {
        self.epochs_for(self.retention.tombstone_secs)
    }

    /// How long a decline lasts, in epochs.
    #[must_use]
    pub const fn decline_epochs(&self) -> u64 {
        self.epochs_for(self.retention.decline_secs)
    }

    /// A lifetime in days as epochs.
    #[must_use]
    pub const fn lifetime_epochs(&self, days: u32) -> u64 {
        self.epochs_per_day().saturating_mul(days as u64)
    }

    /// Whether the set is usable.
    ///
    /// # Errors
    ///
    /// A message naming the first inconsistent value.
    pub fn validate(&self) -> Result<(), String> {
        self.limits.validate().map_err(|e| format!("{e:?}"))?;
        if self.epoch_secs == 0 {
            return Err("bud.epoch_secs must be positive".into());
        }
        let a = &self.audit;
        if a.full_window_secs == 0 || a.mobile_window_secs == 0 {
            return Err("bud.audit windows must be positive".into());
        }
        if a.full_loss_secs < a.full_window_secs || a.mobile_loss_secs < a.mobile_window_secs {
            return Err("bud.audit loss time must cover at least one answer window".into());
        }
        if a.full_ppm > 1_000_000 || a.mobile_ppm > 1_000_000 {
            return Err("bud.audit rates are ppm".into());
        }
        if a.mobile_sample_ppm > 1_000_000
            || a.score_floor_ppm > 1_000_000
            || a.loss_penalty_ppm > 1_000_000
        {
            return Err("bud.audit shares are ppm".into());
        }
        // Each of these is work every node does in one epoch step.
        if a.segments_per_epoch == 0
            || a.segments_per_epoch > 1_024
            || a.escalation_audits > 64
            || a.score_min_asked == 0
            || a.reclaim_challenges == 0
            || a.reclaim_challenges > 64
        {
            return Err("bud.audit: a sampled audit count is out of range".into());
        }
        if a.score_window_secs == 0 || a.request_fee == 0 {
            return Err("bud.audit.score_window_secs and request_fee must be positive".into());
        }
        let p = &self.placement;
        if p.min_full_holders < 4 {
            return Err("bud.placement.min_full_holders: the fault base needs four".into());
        }
        if p.max_full_holders < p.min_full_holders {
            return Err("bud.placement.max_full_holders below the minimum".into());
        }
        if p.seed_lag_epochs < 3 {
            return Err(
                "bud.placement.seed_lag_epochs: the seed must be unknown at registration".into(),
            );
        }
        if p.ack_deadline_secs == 0 {
            return Err("bud.placement.ack_deadline_secs must be positive".into());
        }
        if p.capacity_fill_ppm == 0 || p.capacity_fill_ppm > 1_000_000 {
            return Err("bud.placement.capacity_fill_ppm is ppm in 1..=1000000".into());
        }
        let [kale, denge, yalin] = p.class_fault_ppm;
        if kale > 333_333 || kale < denge || denge < yalin || yalin == 0 {
            return Err(
                "bud.placement.class_fault_ppm falls from at most 333333 and stays above 0".into(),
            );
        }
        if p.mobile_extra_ppm > 1_000_000 {
            return Err("bud.placement.mobile_extra_ppm is ppm".into());
        }
        // The class table ends there.
        if p.max_full_holders > super::placement::MOST_FULL_HOLDERS {
            return Err("bud.placement.max_full_holders is at most 1024".into());
        }
        if self.fees.reference_share_ppm > 1_000_000 {
            return Err("bud.fees.reference_share_ppm is ppm".into());
        }
        if self.reference.max_dependents == 0 {
            return Err("bud.reference.max_dependents must be positive".into());
        }
        // A cover counts sixteen sources and a row's length fits one byte.
        let f = &self.refs;
        if f.max_refs == 0
            || f.max_refs as usize > super::film::MAX_SOURCES
            || !(1..=255).contains(&f.chain_max_differences)
            || !(1..=64).contains(&f.read_budget_x)
            || f.read_budget_min == 0
        {
            return Err("bud.refs: a number is out of range".into());
        }
        let r = &self.reencode;
        if r.split_ppm.iter().map(|p| u64::from(*p)).sum::<u64>() != 1_000_000 {
            return Err("bud.reencode.split_ppm adds up to 1000000".into());
        }
        if r.committee_size == 0
            || r.committee_size > 64
            || r.committee_quorum > r.committee_size
            || r.committee_quorum <= r.committee_size / 2
            || r.committee_domains == 0
            || r.committee_domains > r.committee_size
            || !(1..=1_000).contains(&r.bond_x)
            || r.challenge_epochs < 2
            || r.probation_epochs == 0
        {
            return Err("bud.reencode: a number is out of range".into());
        }
        let y = &self.party;
        if y.max_parties < 2 || y.max_records_per_account == 0 || y.pending_secs == 0 {
            return Err("bud.party: two parties, one record and a positive wait at least".into());
        }
        // Votes move a price by a factor, so a price of zero stays zero: a
        // private network that charges nothing sets it so.
        if self.tickets.lane_places == 0 || self.tickets.lane_places > 1 << 40 {
            return Err("bud.tickets.lane_places is 1..=2^40".into());
        }
        let r = &self.repair;
        if r.space_multiplier < 2 {
            return Err(
                "bud.repair.space_multiplier: the first placement needs room to repair".into(),
            );
        }
        if r.repair_audit_ppm > 1_000_000 {
            return Err("bud.repair.repair_audit_ppm is ppm".into());
        }
        if r.sweep_objects_per_epoch == 0 || r.sweep_objects_per_epoch > 100_000 {
            return Err("bud.repair.sweep_objects_per_epoch is 1..=100000".into());
        }
        let t = &self.retention;
        if t.paid_view_secs == 0 || t.tombstone_secs == 0 || t.decline_secs == 0 {
            return Err("bud.retention times must be positive".into());
        }
        if t.max_declines_per_validator == 0 {
            return Err("bud.retention.max_declines_per_validator must be positive".into());
        }
        if self.fees.min_fee == 0 || self.fees.price_per_gib_year == 0 {
            return Err("bud.fees must be positive".into());
        }
        if !(100..=10_000).contains(&self.fees.surge_max_x100) {
            return Err("bud.fees.surge_max_x100 is hundredths in 100..=10000".into());
        }
        Ok(())
    }

    /// The set with one governance key changed, checked.
    ///
    /// # Errors
    ///
    /// An unknown key, a value that does not parse, or a result that fails
    /// [`BudParams::validate`].
    pub fn with_update(&self, key: &str, value: &str) -> Result<Self, String> {
        let mut next = *self;
        let int = |v: &str| -> Result<u64, String> {
            v.parse::<u64>().map_err(|e| format!("invalid {key}: {e}"))
        };
        let small = |v: &str| -> Result<u32, String> {
            v.parse::<u32>().map_err(|e| format!("invalid {key}: {e}"))
        };
        match key {
            "bud.limits.max_object_bytes" => next.limits.max_object_bytes = int(value)?,
            "bud.limits.volume_member_max_bytes" => {
                next.limits.volume_member_max_bytes = int(value)?;
            }
            "bud.limits.mobile_quota_min_bytes" => {
                next.limits.mobile_quota_min_bytes = int(value)?;
            }
            "bud.limits.mobile_quota_max_bytes" => {
                next.limits.mobile_quota_max_bytes = int(value)?;
            }
            "bud.fees.price_per_gib_year" => next.fees.price_per_gib_year = int(value)?,
            "bud.fees.min_fee" => next.fees.min_fee = int(value)?,
            "bud.fees.reference_share_ppm" => next.fees.reference_share_ppm = small(value)?,
            "bud.fees.volume_member_min_fee" => next.fees.volume_member_min_fee = int(value)?,
            "bud.fees.surge_start_ppm" => next.fees.surge_start_ppm = small(value)?,
            "bud.fees.surge_max_x100" => next.fees.surge_max_x100 = small(value)?,
            "bud.audit.full_window_secs" => next.audit.full_window_secs = int(value)?,
            "bud.audit.mobile_window_secs" => next.audit.mobile_window_secs = int(value)?,
            "bud.audit.full_loss_secs" => next.audit.full_loss_secs = int(value)?,
            "bud.audit.mobile_loss_secs" => next.audit.mobile_loss_secs = int(value)?,
            "bud.audit.full_ppm" => next.audit.full_ppm = small(value)?,
            "bud.audit.mobile_ppm" => next.audit.mobile_ppm = small(value)?,
            "bud.audit.segments_per_epoch" => next.audit.segments_per_epoch = small(value)?,
            "bud.audit.mobile_sample_ppm" => next.audit.mobile_sample_ppm = small(value)?,
            "bud.audit.request_fee" => next.audit.request_fee = int(value)?,
            "bud.audit.score_window_secs" => next.audit.score_window_secs = int(value)?,
            "bud.audit.escalation_audits" => next.audit.escalation_audits = small(value)?,
            "bud.audit.score_min_asked" => next.audit.score_min_asked = small(value)?,
            "bud.audit.score_floor_ppm" => next.audit.score_floor_ppm = small(value)?,
            "bud.audit.reclaim_challenges" => next.audit.reclaim_challenges = small(value)?,
            "bud.audit.miss_weight" => next.audit.miss_weight = small(value)?,
            "bud.audit.loss_penalty_ppm" => next.audit.loss_penalty_ppm = small(value)?,
            "bud.placement.min_full_holders" => next.placement.min_full_holders = small(value)?,
            "bud.placement.max_full_holders" => next.placement.max_full_holders = small(value)?,
            "bud.placement.max_mobile_holders" => {
                next.placement.max_mobile_holders = small(value)?;
            }
            "bud.placement.ack_deadline_secs" => next.placement.ack_deadline_secs = int(value)?,
            "bud.placement.capacity_fill_ppm" => {
                next.placement.capacity_fill_ppm = small(value)?;
            }
            "bud.placement.class_fault_ppm" => {
                let read = value
                    .split(',')
                    .map(|v| small(v.trim()))
                    .collect::<Result<Vec<u32>, String>>()?;
                next.placement.class_fault_ppm = read
                    .try_into()
                    .map_err(|_| format!("invalid {key}: three values, comma separated"))?;
            }
            "bud.placement.mobile_extra_ppm" => {
                next.placement.mobile_extra_ppm = small(value)?;
            }
            "bud.activation.custody_rule_2"
            | "bud.activation.qrv_rule_1"
            | "bud.activation.pointer_1"
            | "bud.activation.sealed_tickets"
            | "bud.activation.sealed_moves"
            | "bud.activation.data_lanes"
            | "bud.activation.lane_owners" => {
                // Records are read by the rule they were registered under,
                // so a rule never moves once it is set.
                let rule = match key {
                    "bud.activation.qrv_rule_1" => &mut next.activation.qrv_rule_1,
                    "bud.activation.pointer_1" => &mut next.activation.pointer_1,
                    "bud.activation.sealed_tickets" => &mut next.activation.sealed_tickets,
                    "bud.activation.sealed_moves" => &mut next.activation.sealed_moves,
                    "bud.activation.data_lanes" => &mut next.activation.data_lanes,
                    "bud.activation.lane_owners" => &mut next.activation.lane_owners,
                    _ => &mut next.activation.custody_rule_2,
                };
                if rule.is_some() {
                    return Err(format!("{key} is already set"));
                }
                *rule = Some(int(value)?);
            }
            "bud.tickets.lane_places" => next.tickets.lane_places = int(value)?,
            "bud.repair.space_multiplier" => next.repair.space_multiplier = small(value)?,
            "bud.repair.repair_audit_ppm" => next.repair.repair_audit_ppm = small(value)?,
            "bud.repair.sweep_objects_per_epoch" => {
                next.repair.sweep_objects_per_epoch = small(value)?;
            }
            "bud.retention.paid_view_secs" => next.retention.paid_view_secs = int(value)?,
            "bud.retention.tombstone_secs" => next.retention.tombstone_secs = int(value)?,
            "bud.retention.decline_secs" => next.retention.decline_secs = int(value)?,
            "bud.retention.max_declines_per_validator" => {
                next.retention.max_declines_per_validator = small(value)?;
            }
            "bud.reference.retire_mode" => {
                next.reference.retire_mode = match value {
                    "Handover" => RetireMode::Handover,
                    "Rebase" => RetireMode::Rebase,
                    other => return Err(format!("invalid {key}: {other}")),
                };
            }
            "bud.reference.max_dependents" => next.reference.max_dependents = small(value)?,
            "bud.refs.max_refs" => next.refs.max_refs = small(value)?,
            "bud.refs.read_budget_x" => next.refs.read_budget_x = small(value)?,
            "bud.refs.read_budget_min" => next.refs.read_budget_min = int(value)?,
            "bud.refs.chain_max_differences" => {
                next.refs.chain_max_differences = small(value)?;
            }
            "bud.reencode.split_ppm" => {
                let read = value
                    .split(',')
                    .map(|v| small(v.trim()))
                    .collect::<Result<Vec<u32>, String>>()?;
                next.reencode.split_ppm = read
                    .try_into()
                    .map_err(|_| format!("invalid {key}: three values, comma separated"))?;
            }
            "bud.reencode.committee_size" => next.reencode.committee_size = small(value)?,
            "bud.reencode.committee_quorum" => next.reencode.committee_quorum = small(value)?,
            "bud.reencode.committee_domains" => next.reencode.committee_domains = small(value)?,
            "bud.reencode.bond_x" => next.reencode.bond_x = small(value)?,
            "bud.reencode.challenge_epochs" => next.reencode.challenge_epochs = int(value)?,
            "bud.reencode.probation_epochs" => next.reencode.probation_epochs = int(value)?,
            "bud.party.max_parties" => next.party.max_parties = small(value)?,
            "bud.party.max_records_per_account" => {
                next.party.max_records_per_account = small(value)?;
            }
            "bud.party.pending_secs" => next.party.pending_secs = int(value)?,
            other => return Err(format!("unknown B.U.D. parameter: {other}")),
        }
        next.validate()?;
        Ok(next)
    }
}

impl Default for BudParams {
    fn default() -> Self {
        Self::TESTNET
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_governance_key_cannot_make_storage_free() {
        let priced = BudParams::NEW_CHAIN;
        for key in ["bud.fees.min_fee", "bud.fees.price_per_gib_year"] {
            assert!(priced.with_update(key, "0").is_err(), "{key}");
        }
    }

    #[test]
    fn windows_are_wall_clock_whatever_the_epoch() {
        let testnet = BudParams::TESTNET;
        let a = testnet.audit_epochs();
        assert_eq!(a.full_window, 48, "2 hours of 150-second epochs");
        assert_eq!(a.mobile_window, 576, "24 hours of 150-second epochs");
        assert_eq!(a.full_loss, 576);
        assert_eq!(a.mobile_loss, 7 * 576);
        let hourly = testnet.with_epoch_secs(3600).audit_epochs();
        assert_eq!(hourly.full_window, 2);
        assert_eq!(hourly.mobile_window, 24);
        assert_eq!(testnet.fee_schedule().epochs_per_day, 576);
        assert_eq!(
            testnet.with_epoch_secs(3600).fee_schedule().epochs_per_day,
            24
        );
        // The stored schedule says the same as the effective one: a genesis
        // file serializes it, and its hash commits to what it says.
        assert_eq!(testnet.with_epoch_secs(3600).fees.epochs_per_day, 24);
        assert_eq!(testnet.with_epoch_secs(10).fees.epochs_per_day, 8_640);
        assert_eq!(testnet.epochs_for(0), 1);
        assert_eq!(testnet.epochs_for(151), 2);
    }

    #[test]
    fn every_governance_key_moves_its_value_and_bad_values_are_refused() {
        let base = BudParams::TESTNET;
        base.validate().unwrap();
        for key in BUD_GOVERNANCE_KEYS {
            let current = serde_json::to_value(base).unwrap();
            let (group, field) = key
                .strip_prefix("bud.")
                .and_then(|k| k.split_once('.'))
                .unwrap();
            if group == "activation" {
                let next = base.with_update(key, "7").unwrap();
                let moved = serde_json::to_value(next).unwrap();
                assert_eq!(moved[group][field].as_u64(), Some(7), "{key}");
                assert!(next.with_update(key, "8").is_err(), "{key} moved twice");
                continue;
            }
            if *key == "bud.reencode.split_ppm" {
                let next = base.with_update(key, "600000,300000,100000").unwrap();
                assert_eq!(next.reencode.split_ppm, [600_000, 300_000, 100_000]);
                assert!(base.with_update(key, "600000,300000,200000").is_err());
                continue;
            }
            if *key == "bud.placement.class_fault_ppm" {
                let next = base.with_update(key, "300000, 200000,100000").unwrap();
                assert_eq!(next.placement.class_fault_ppm, [300_000, 200_000, 100_000]);
                assert!(base.with_update(key, "300000,200000").is_err());
                assert!(base.with_update(key, "100000,200000,300000").is_err());
                assert!(base.with_update(key, "400000,200000,100000").is_err());
                continue;
            }
            let Some(old) = current[group][field].as_u64() else {
                // The one other non-numeric key, the retirement mode.
                assert_eq!(*key, "bud.reference.retire_mode");
                let next = base.with_update(key, "Rebase").unwrap();
                assert_eq!(next.reference.retire_mode, RetireMode::Rebase);
                assert!(base.with_update(key, "Burn").is_err());
                continue;
            };
            let next = base.with_update(key, &(old + 1).to_string());
            if let Ok(next) = next {
                let moved = serde_json::to_value(next).unwrap();
                assert_eq!(moved[group][field].as_u64(), Some(old + 1), "{key}");
            }
        }
        assert!(base.with_update("bud.audit.full_window_secs", "0").is_err());
        assert!(base
            .with_update("bud.placement.min_full_holders", "3")
            .is_err());
        assert!(base.with_update("bud.audit.full_loss_secs", "60").is_err());
        assert!(base.with_update("bud.epoch_secs", "1").is_err());
        assert!(base.with_update("bud.fees.min_fee", "x").is_err());
        assert!(base
            .with_update("bud.placement.capacity_fill_ppm", "0")
            .is_err());
        assert!(base
            .with_update("bud.placement.capacity_fill_ppm", "1000001")
            .is_err());
        assert!(base
            .with_update("bud.limits.min_lifetime_days", "30")
            .is_err());
    }

    #[test]
    fn the_lifetime_floor_is_the_placement_and_acknowledgement_window() {
        let t = BudParams::TESTNET;
        assert_eq!(t.ack_deadline_epochs(), 12);
        assert_eq!(t.min_lifetime_epochs(), 3 + 12 + 1);
        assert_eq!(t.min_lifetime_epochs() * t.epoch_secs, 40 * 60);
    }

    #[test]
    fn a_genesis_set_without_the_new_groups_starts_with_the_testnet_values() {
        let mut json = serde_json::to_value(BudParams::TESTNET).unwrap();
        let obj = json.as_object_mut().unwrap();
        obj.remove("reference");
        obj.remove("party");
        obj.remove("refs");
        let placement = obj["placement"].as_object_mut().unwrap();
        placement.remove("capacity_fill_ppm");
        placement.remove("class_fault_ppm");
        placement.remove("mobile_extra_ppm");
        obj.remove("activation");
        obj["fees"]
            .as_object_mut()
            .unwrap()
            .remove("reference_share_ppm");
        let back: BudParams = serde_json::from_value(json).unwrap();
        assert_eq!(back, BudParams::TESTNET);
        // A rule the file does not name stays closed at every epoch.
        assert!(!back.custody_rule_2_at(u64::MAX));
        assert!(BudParams::NEW_CHAIN.custody_rule_2_at(0));
        BudParams::NEW_CHAIN.validate().unwrap();
    }
}
