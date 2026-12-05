//! Locked dual finality: the decision core, as pure functions over values.
//!
//! A checkpoint is final only when two local lanes certified it, each with its
//! own seat quorum of `floor(2A/3) + 1`:
//!
//! * lane A, the stake committee, signing with BLS12-381;
//! * lane B, the bonded work lane, signing with hash-based LMS.
//!
//! The lanes lock each other: lane A's vote binds the lock tip of the
//! checkpoint block, and lane B's attestation binds lane A's commitment root.
//! A certificate with one lane, or with one of the two lock fields absent, is
//! not final in any mode. There is no partial verdict and no single-lane value
//! anywhere in this module.
//!
//! | Function | Rule |
//! |---|---|
//! | [`check_lane_independence`] | two lanes are two mechanisms over disjoint members |
//! | [`check_ldf_certificate`] | one chain id, both quorums, both lock fields |
//! | [`check_header_succession`] | `prev_ldf_root` chains, `final_height` never regresses, the policy is known |
//! | [`derive_echo_groups`] | echoes whose members intersect share a group; an underivable one adds nothing |
//! | [`CoFinality::derive`] | the grade and the absolute break condition, from groups alone |
//! | [`derive_conjunction`] | one collateral per group, summed only across disjoint groups |
//!
//! The grade counts independent confirmations and nothing else. It never raises
//! a number in [`FinalityGuarantee`]: the guarantee of a locked dual checkpoint
//! is the [`FinalityGuarantee::meet`] of its two lanes, so two lanes claim no
//! higher fault tolerance than one, and an echo neither weakens nor strengthens
//! it. No value combines the lanes by taking the stronger of the two.
//!
//! Independence is derived, never declared. A family comes from the engine
//! kind of a domain or the adapter of an external chain; a group comes from the
//! registered members. Where members cannot be derived, the echo falls into the
//! group of the local lanes, which is the conservative answer: it adds no
//! confirmation and no collateral.
//!
//! Signature verification is the lane engine's work; these functions decide
//! what a verified tally is worth.
//!
//! WIRING: the global finality certificate carries the record through
//! `GlobalFinalityCertificate::with_co_finality`; the lane engines (block lock,
//! work lane, header fields) call the checks as each of them lands.

use crate::core::address::Address;
use crate::core::hash::{hash_fields_bytes, presence_tagged};
use crate::cross_domain::external::AdapterSpec;
use crate::crypto::facts::QuantumClass;
use crate::domain::types::ConsensusKind;
use crate::settlement::universal_finality::{
    FinalityGuarantee, FinalityReversibility, FINALITY_BINDS_ALL,
};
use core::fmt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const LDF_CERTIFICATE_TAG: &[u8] = b"BDLM_LDF_CERT_V1";
const LDF_HEADER_TAG: &[u8] = b"BDLM_LDF_HEADER_V1";
const CO_FINALITY_TAG: &[u8] = b"BDLM_CO_FINALITY_V1";

/// Group of the two local lanes. An echo that shares a member with a lane, or
/// whose members cannot be derived, falls into it and adds nothing.
pub const LOCAL_LANE_GROUP: u32 = 0;

/// Fault tolerance of either lane's seat quorum, in basis points: `floor(10_000 / 3)`.
/// The second lane does not raise it.
const LANE_FAULT_TOLERANCE_BPS: u16 = 3_333;

/// Most echo domains one record may carry. Grouping is quadratic in this.
pub const MAX_ECHOES: usize = 64;

/// The family both local lanes fall into: each is a bonded seat quorum.
pub const LOCAL_LANE_FAMILY: ConsensusFamily = ConsensusFamily::StakeQuorum;

/// The two local lanes. There is no third local lane and no single-lane mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocalLane {
    /// Lane A: the stake committee, BLS12-381 seats.
    Signature,
    /// Lane B: the bonded work lane, LMS-SHA256 seats.
    Work,
}

impl LocalLane {
    /// The mechanism a lane must sign with. A lane that signs with anything
    /// else is not that lane.
    #[must_use]
    pub const fn mechanism(self) -> LaneMechanism {
        match self {
            Self::Signature => LaneMechanism::Bls12381,
            Self::Work => LaneMechanism::LmsSha256,
        }
    }

    const fn wire_byte(self) -> u8 {
        match self {
            Self::Signature => 0,
            Self::Work => 1,
        }
    }
}

/// A signing mechanism a seat table can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LaneMechanism {
    /// BLS12-381 aggregate signatures.
    Bls12381,
    /// ML-DSA signatures. Paired with BLS over the same validator set it is a
    /// second key, not a second lane.
    MlDsa,
    /// LMS over SHA-256, stateful and hash-based.
    LmsSha256,
}

impl LaneMechanism {
    /// What a quantum adversary has to break to forge this mechanism.
    #[must_use]
    pub const fn quantum_class(self) -> QuantumClass {
        match self {
            Self::Bls12381 => QuantumClass::Classical,
            Self::MlDsa => QuantumClass::Lattice,
            Self::LmsSha256 => QuantumClass::Hash,
        }
    }
}

/// The guarantee one lane's quorum gives on its own: a deterministic,
/// slashable seat quorum that binds every commitment and tolerates a third.
#[must_use]
pub const fn lane_guarantee(lane: LocalLane) -> FinalityGuarantee {
    FinalityGuarantee {
        reversibility: FinalityReversibility::DeterministicQuorum,
        quantum_posture: lane.mechanism().quantum_class(),
        attestation: FINALITY_BINDS_ALL,
        slashable_backing: true,
        fault_tolerance_bps: LANE_FAULT_TOLERANCE_BPS,
    }
}

/// The seats needed for a lane quorum: `floor(2A/3) + 1` of `A` seats.
///
/// Written as `2 * (A / 3) + (2 * (A % 3)) / 3 + 1` so that no intermediate
/// value exceeds `A`, and the rule holds at `u32::MAX` without widening.
#[must_use]
pub const fn seat_quorum(seats_total: u32) -> u32 {
    2 * (seats_total / 3) + (2 * (seats_total % 3)) / 3 + 1
}

/// A consensus family, derived from an engine kind or an adapter. Two
/// confirmations from one family are not independent in mechanism, whatever
/// their members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ConsensusFamily {
    /// A bonded committee signs; a third of the bond is the fault bound.
    StakeQuorum,
    /// An admitted authority set signs, with no bond behind the signature.
    AuthorityQuorum,
    /// Cumulative hash work decides.
    Work,
    /// Committed space and sequential delay decide.
    Space,
    /// A validity proof decides; no quorum is trusted.
    Validity,
    /// The family cannot be derived from what the registry holds.
    Underivable,
}

impl ConsensusFamily {
    /// The family of a domain's own engine.
    #[must_use]
    pub const fn of_kind(kind: &ConsensusKind) -> Self {
        match kind {
            ConsensusKind::PoS
            | ConsensusKind::Bft
            | ConsensusKind::Poh
            | ConsensusKind::Dag
            | ConsensusKind::StorageAttestation(_)
            | ConsensusKind::AiInference => Self::StakeQuorum,
            ConsensusKind::PoA => Self::AuthorityQuorum,
            ConsensusKind::PoW => Self::Work,
            ConsensusKind::Pospace => Self::Space,
            ConsensusKind::Zk => Self::Validity,
            ConsensusKind::Custom(_) => Self::Underivable,
        }
    }

    /// The family of an external chain, from the adapter that verifies it.
    /// No wildcard arm: a new adapter states its family.
    #[must_use]
    pub const fn of_adapter(spec: &AdapterSpec) -> Self {
        match spec {
            AdapterSpec::EthereumSync { .. }
            | AdapterSpec::CasperFfg { .. }
            | AdapterSpec::MysticetiDag { .. }
            | AdapterSpec::TendermintCommit { .. }
            | AdapterSpec::HotStuffQc { .. }
            | AdapterSpec::DagCertificate { .. }
            | AdapterSpec::BabylonEots { .. }
            | AdapterSpec::SolanaTowerBft { .. }
            | AdapterSpec::AptosJolteonBft { .. }
            | AdapterSpec::NearDoomslugBft { .. } => Self::StakeQuorum,
            AdapterSpec::HoneyBadgerBft { .. } | AdapterSpec::ChainKeyNiDkg { .. } => {
                Self::AuthorityQuorum
            }
            AdapterSpec::BitcoinSpv { .. }
            | AdapterSpec::BitcoinSpvTimestamped { .. }
            | AdapterSpec::BitVmCovenant { .. }
            | AdapterSpec::NipopowSuperblock { .. }
            | AdapterSpec::Ghostdag { .. } => Self::Work,
            AdapterSpec::PoSpaceVdf { .. } => Self::Space,
            AdapterSpec::ZkVm { .. }
            | AdapterSpec::HeterogeneousMultiProver { .. }
            | AdapterSpec::StarkValidityRollup { .. } => Self::Validity,
            AdapterSpec::DataAvailability { .. } => Self::Underivable,
        }
    }

    /// Whether a confirmation from this family is a different mechanism from
    /// the local lanes. An underivable family is not.
    #[must_use]
    pub const fn differs_from_local_lanes(self) -> bool {
        !matches!(self, Self::StakeQuorum | Self::Underivable)
    }

    const fn wire_byte(self) -> u8 {
        match self {
            Self::StakeQuorum => 0,
            Self::AuthorityQuorum => 1,
            Self::Work => 2,
            Self::Space => 3,
            Self::Validity => 4,
            Self::Underivable => 5,
        }
    }
}

/// The number of independent confirmations a final checkpoint carries.
///
/// A label, not a security level: it raises no fault tolerance and adds no
/// bits. There is no single-lane value, because a single-lane certificate is
/// not final. The surface discriminant of "no certificate" is `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FinalityGrade {
    /// Both local lanes certified it.
    Dual,
    /// Both lanes, plus an echo from a different consensus family.
    DualFamily,
    /// Reserved: both lanes plus further registered echoes.
    Triple,
    /// Reserved: both lanes plus further registered echoes from different families.
    TripleFamily,
}

impl FinalityGrade {
    /// The discriminant every read surface uses (`1..=4`; `0` is "not final").
    #[must_use]
    pub const fn discriminant(self) -> u8 {
        match self {
            Self::Dual => 1,
            Self::DualFamily => 2,
            Self::Triple => 3,
            Self::TripleFamily => 4,
        }
    }

    /// Independent confirmations this grade stands for.
    #[must_use]
    pub const fn confirmations(self) -> u8 {
        match self {
            Self::Dual | Self::DualFamily => 2,
            Self::Triple | Self::TripleFamily => 3,
        }
    }

    /// Whether at least one confirmation comes from a different family.
    #[must_use]
    pub const fn has_other_family(self) -> bool {
        matches!(self, Self::DualFamily | Self::TripleFamily)
    }

    /// Whether this grade meets `required`: at least as many confirmations,
    /// and a different family wherever `required` asks for one.
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        self.confirmations() >= required.confirmations()
            && (!required.has_other_family() || self.has_other_family())
    }
}

/// One row of the finality policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalityPolicy {
    /// The id a header names in `finality_policy_id`.
    pub id: u32,
    /// The lowest grade the policy accepts.
    pub min_grade: FinalityGrade,
}

/// The base policy every checkpoint satisfies: both local lanes.
pub const BASE_FINALITY_POLICY_ID: u32 = 1;

/// The policy table fixed at genesis. A row changes only by a dual-lane
/// decision with a future activation height; ids above 2 are reserved for the
/// grades that count further echoes.
pub const GENESIS_FINALITY_POLICIES: [FinalityPolicy; 2] = [
    FinalityPolicy {
        id: BASE_FINALITY_POLICY_ID,
        min_grade: FinalityGrade::Dual,
    },
    FinalityPolicy {
        id: 2,
        min_grade: FinalityGrade::DualFamily,
    },
];

/// The genesis policy with `id`, if the table has one.
#[must_use]
pub const fn finality_policy(id: u32) -> Option<FinalityPolicy> {
    let mut i = 0;
    while i < GENESIS_FINALITY_POLICIES.len() {
        if GENESIS_FINALITY_POLICIES[i].id == id {
            return Some(GENESIS_FINALITY_POLICIES[i]);
        }
        i += 1;
    }
    None
}

/// Refuse unless policy `id` exists and `grade` meets it.
///
/// # Errors
///
/// [`LdfError::PolicyUnknown`] for an id the table does not hold, and
/// [`LdfError::GradeBelowPolicy`] when the grade falls short.
pub const fn check_policy(id: u32, grade: FinalityGrade) -> Result<(), LdfError> {
    let Some(policy) = finality_policy(id) else {
        return Err(LdfError::PolicyUnknown { id });
    };
    if grade.satisfies(policy.min_grade) {
        Ok(())
    } else {
        Err(LdfError::GradeBelowPolicy { id, grade })
    }
}

/// Why a locked dual finality rule refused its input. Every check is
/// fail-closed: the first broken rule is the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LdfError {
    /// A certificate, vote or attestation names another chain.
    ChainIdMismatch {
        /// The chain id the check runs for.
        expected: u64,
        /// The chain id found.
        found: u64,
    },
    /// A lane slot holds no tally: the certificate is single-lane.
    LaneMissing {
        /// The lane without a tally.
        lane: LocalLane,
    },
    /// A tally sits in the other lane's slot, or a seat table claims the wrong lane.
    LaneSlotMismatch {
        /// The lane the slot belongs to.
        expected: LocalLane,
        /// The lane found in it.
        found: LocalLane,
    },
    /// A lane's signed seats do not reach `floor(2A/3) + 1`.
    BelowQuorum {
        /// The lane short of quorum.
        lane: LocalLane,
        /// Seats that signed.
        signed: u32,
        /// Seats needed.
        needed: u32,
    },
    /// A tally names a seat outside the table, or a seat twice, or out of order.
    MalformedTally {
        /// The lane whose tally is malformed.
        lane: LocalLane,
    },
    /// One of the two mutual-lock fields is absent.
    MutualLockMissing {
        /// The lane whose lock field is absent.
        lane: LocalLane,
    },
    /// Both lanes are the same member set: one lane, signed twice.
    SingleLane,
    /// An address holds a seat in both lanes.
    AddressInBothLanes {
        /// The shared address.
        address: Address,
    },
    /// A lane's seat table is empty.
    EmptyLane {
        /// The empty lane.
        lane: LocalLane,
    },
    /// A lane signs with a mechanism other than its own.
    MechanismMismatch {
        /// The lane.
        lane: LocalLane,
        /// The mechanism its seat table uses.
        found: LaneMechanism,
    },
    /// A header does not sit at the next height.
    HeightNotSuccessor {
        /// The previous header's height.
        previous: u64,
        /// The height found.
        found: u64,
    },
    /// `prev_ldf_root` is not the previous header's `ldf_root`.
    PrevLdfRootMismatch,
    /// `final_height` went backwards.
    FinalHeightRegressed {
        /// The previous final height.
        previous: u64,
        /// The final height found.
        found: u64,
    },
    /// `final_height` is not below the header's own height: a block cannot
    /// carry the certificate that signs it.
    FinalHeightAhead {
        /// The header height.
        height: u64,
        /// The final height found.
        final_height: u64,
    },
    /// The header names no finality policy.
    PolicyMissing,
    /// The header names a policy the genesis table does not hold.
    PolicyUnknown {
        /// The id found.
        id: u32,
    },
    /// The grade does not meet the named policy.
    GradeBelowPolicy {
        /// The policy id.
        id: u32,
        /// The grade found.
        grade: FinalityGrade,
    },
    /// The same echo domain appears twice.
    DuplicateEcho {
        /// The repeated domain.
        domain_id: u32,
    },
    /// More than [`MAX_ECHOES`] echoes.
    TooManyEchoes,
    /// A co-finality record does not match the derivation from its own legs.
    MalformedCoFinality,
}

impl fmt::Display for LdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChainIdMismatch { expected, found } => {
                write!(f, "chain id {found} where {expected} was expected")
            }
            Self::LaneMissing { lane } => write!(f, "{lane:?} lane is absent: single-lane"),
            Self::LaneSlotMismatch { expected, found } => {
                write!(f, "{found:?} lane in the {expected:?} slot")
            }
            Self::BelowQuorum {
                lane,
                signed,
                needed,
            } => write!(f, "{lane:?} lane signed {signed} of {needed} needed seats"),
            Self::MalformedTally { lane } => write!(f, "{lane:?} lane tally is malformed"),
            Self::MutualLockMissing { lane } => write!(f, "{lane:?} lane lock field is absent"),
            Self::SingleLane => write!(f, "both lanes are one member set"),
            Self::AddressInBothLanes { address } => {
                write!(f, "{address:?} holds a seat in both lanes")
            }
            Self::EmptyLane { lane } => write!(f, "{lane:?} lane has no seats"),
            Self::MechanismMismatch { lane, found } => {
                write!(f, "{lane:?} lane signs with {found:?}")
            }
            Self::HeightNotSuccessor { previous, found } => {
                write!(f, "height {found} does not follow {previous}")
            }
            Self::PrevLdfRootMismatch => write!(f, "prev_ldf_root does not chain"),
            Self::FinalHeightRegressed { previous, found } => {
                write!(f, "final height went from {previous} back to {found}")
            }
            Self::FinalHeightAhead {
                height,
                final_height,
            } => write!(
                f,
                "final height {final_height} is not below height {height}"
            ),
            Self::PolicyMissing => write!(f, "no finality policy named"),
            Self::PolicyUnknown { id } => write!(f, "finality policy {id} is not in the table"),
            Self::GradeBelowPolicy { id, grade } => {
                write!(f, "grade {grade:?} does not meet policy {id}")
            }
            Self::DuplicateEcho { domain_id } => write!(f, "echo domain {domain_id} repeated"),
            Self::TooManyEchoes => write!(f, "more than {MAX_ECHOES} echoes"),
            Self::MalformedCoFinality => write!(f, "co-finality record does not re-derive"),
        }
    }
}

impl std::error::Error for LdfError {}

/// One lane's seat table for an epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneSet {
    /// The lane this table seats.
    pub lane: LocalLane,
    /// The mechanism its seats sign with.
    pub mechanism: LaneMechanism,
    /// Seat holders, one entry per seat.
    pub seats: Vec<Address>,
}

impl LaneSet {
    fn members(&self) -> BTreeSet<Address> {
        self.seats.iter().copied().collect()
    }
}

/// Refuse unless `signature` and `work` are two lanes: lane A and lane B in
/// their own slots, non-empty, over disjoint members, each with its own mechanism.
///
/// Today's BLS and ML-DSA keys of one validator set are one lane signed twice,
/// and are refused as [`LdfError::SingleLane`].
///
/// # Errors
///
/// The first rule broken, in the order listed above.
pub fn check_lane_independence(signature: &LaneSet, work: &LaneSet) -> Result<(), LdfError> {
    for (expected, set) in [(LocalLane::Signature, signature), (LocalLane::Work, work)] {
        if set.lane != expected {
            return Err(LdfError::LaneSlotMismatch {
                expected,
                found: set.lane,
            });
        }
        if set.seats.is_empty() {
            return Err(LdfError::EmptyLane { lane: expected });
        }
    }
    let a = signature.members();
    let b = work.members();
    if a == b {
        return Err(LdfError::SingleLane);
    }
    if let Some(shared) = a.intersection(&b).next() {
        return Err(LdfError::AddressInBothLanes { address: *shared });
    }
    for set in [signature, work] {
        if set.mechanism != set.lane.mechanism() {
            return Err(LdfError::MechanismMismatch {
                lane: set.lane,
                found: set.mechanism,
            });
        }
    }
    Ok(())
}

/// One lane's verified tally over a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneTally {
    /// The lane that signed.
    pub lane: LocalLane,
    /// The chain id every counted vote or attestation was signed under.
    pub chain_id: u64,
    /// Seats in the lane's table for this epoch.
    pub seats_total: u32,
    /// Seat indices whose signature verified, strictly increasing.
    pub signed_seats: Vec<u32>,
}

impl LaneTally {
    fn wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(13 + 4 * self.signed_seats.len());
        out.push(self.lane.wire_byte());
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        out.extend_from_slice(&self.seats_total.to_be_bytes());
        for seat in &self.signed_seats {
            out.extend_from_slice(&seat.to_be_bytes());
        }
        out
    }
}

/// A locked dual finality certificate over one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfCertificate {
    /// The chain the checkpoint belongs to.
    pub chain_id: u64,
    /// The checkpoint height.
    pub checkpoint_height: u64,
    /// The checkpoint block hash both lanes signed.
    pub checkpoint_hash: [u8; 32],
    /// Lane A's tally.
    pub signature_lane: Option<LaneTally>,
    /// Lane B's tally.
    pub work_lane: Option<LaneTally>,
    /// Lane A's lock: the lock tip of the checkpoint block its vote binds.
    pub lock_tip: Option<[u8; 32]>,
    /// Lane B's lock: lane A's commitment root its attestation binds.
    pub signature_commitment_root: Option<[u8; 32]>,
}

impl LdfCertificate {
    /// The root a header commits as `ldf_root`. Every field enters, and an
    /// absent field is distinct from a zero one.
    #[must_use]
    pub fn ldf_root(&self) -> [u8; 32] {
        let tally = |slot: Option<&LaneTally>| {
            slot.map_or_else(|| vec![0u8], |t| [vec![1u8], t.wire_bytes()].concat())
        };
        let signature = tally(self.signature_lane.as_ref());
        let work = tally(self.work_lane.as_ref());
        hash_fields_bytes(&[
            LDF_CERTIFICATE_TAG,
            &self.chain_id.to_be_bytes(),
            &self.checkpoint_height.to_be_bytes(),
            &self.checkpoint_hash,
            &signature,
            &work,
            &presence_tagged(self.lock_tip),
            &presence_tagged(self.signature_commitment_root),
        ])
    }
}

fn check_tally(lane: LocalLane, tally: &LaneTally, chain_id: u64) -> Result<(), LdfError> {
    if tally.lane != lane {
        return Err(LdfError::LaneSlotMismatch {
            expected: lane,
            found: tally.lane,
        });
    }
    if tally.chain_id != chain_id {
        return Err(LdfError::ChainIdMismatch {
            expected: chain_id,
            found: tally.chain_id,
        });
    }
    let mut previous: Option<u32> = None;
    for &seat in &tally.signed_seats {
        if seat >= tally.seats_total || previous.is_some_and(|p| seat <= p) {
            return Err(LdfError::MalformedTally { lane });
        }
        previous = Some(seat);
    }
    let signed =
        u32::try_from(tally.signed_seats.len()).map_err(|_| LdfError::MalformedTally { lane })?;
    let needed = seat_quorum(tally.seats_total);
    if signed < needed {
        return Err(LdfError::BelowQuorum {
            lane,
            signed,
            needed,
        });
    }
    Ok(())
}

/// Refuse unless `cert` is a locked dual finality certificate for `chain_id`:
/// both lanes present, each tally signed under `chain_id` and at quorum, and
/// both mutual-lock fields present.
///
/// # Errors
///
/// The first rule broken: chain id, then lane A, then lane B, then the locks.
pub fn check_ldf_certificate(cert: &LdfCertificate, chain_id: u64) -> Result<(), LdfError> {
    if cert.chain_id != chain_id {
        return Err(LdfError::ChainIdMismatch {
            expected: chain_id,
            found: cert.chain_id,
        });
    }
    for (lane, slot) in [
        (LocalLane::Signature, cert.signature_lane.as_ref()),
        (LocalLane::Work, cert.work_lane.as_ref()),
    ] {
        let tally = slot.ok_or(LdfError::LaneMissing { lane })?;
        check_tally(lane, tally, chain_id)?;
    }
    if cert.lock_tip.is_none() {
        return Err(LdfError::MutualLockMissing {
            lane: LocalLane::Signature,
        });
    }
    if cert.signature_commitment_root.is_none() {
        return Err(LdfError::MutualLockMissing {
            lane: LocalLane::Work,
        });
    }
    Ok(())
}

/// The finality fields a block header carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfHeaderFields {
    /// The header's own height.
    pub height: u64,
    /// Root of the latest locked dual finality certificate.
    pub ldf_root: [u8; 32],
    /// The previous header's `ldf_root`.
    pub prev_ldf_root: [u8; 32],
    /// The highest checkpoint height final under that certificate.
    pub final_height: u64,
    /// The finality policy the header is final under.
    pub finality_policy_id: Option<u32>,
}

impl LdfHeaderFields {
    /// The digest these fields contribute to a header hash. An absent policy
    /// id and policy id `0` give different digests.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut policy = [0u8; 5];
        if let Some(id) = self.finality_policy_id {
            policy[0] = 1;
            policy[1..].copy_from_slice(&id.to_be_bytes());
        }
        hash_fields_bytes(&[
            LDF_HEADER_TAG,
            &self.height.to_be_bytes(),
            &self.ldf_root,
            &self.prev_ldf_root,
            &self.final_height.to_be_bytes(),
            &policy,
        ])
    }
}

/// Refuse unless `next` succeeds `previous`.
///
/// `next` must sit at the next height, carry the previous `ldf_root` as its
/// `prev_ldf_root`, keep `final_height` from regressing or reaching its own
/// height, and name a policy id the genesis table holds.
///
/// # Errors
///
/// The first rule broken, in the order listed above.
pub fn check_header_succession(
    previous: &LdfHeaderFields,
    next: &LdfHeaderFields,
) -> Result<(), LdfError> {
    if previous.height.checked_add(1) != Some(next.height) {
        return Err(LdfError::HeightNotSuccessor {
            previous: previous.height,
            found: next.height,
        });
    }
    if next.prev_ldf_root != previous.ldf_root {
        return Err(LdfError::PrevLdfRootMismatch);
    }
    if next.final_height < previous.final_height {
        return Err(LdfError::FinalHeightRegressed {
            previous: previous.final_height,
            found: next.final_height,
        });
    }
    if next.final_height >= next.height {
        return Err(LdfError::FinalHeightAhead {
            height: next.height,
            final_height: next.final_height,
        });
    }
    let id = next.finality_policy_id.ok_or(LdfError::PolicyMissing)?;
    if finality_policy(id).is_none() {
        return Err(LdfError::PolicyUnknown { id });
    }
    Ok(())
}

/// A domain that echoed a final checkpoint into one of its own blocks.
///
/// The family is derived by the constructor from the engine or the adapter;
/// there is no way to state it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchoSource {
    domain_id: u32,
    family: ConsensusFamily,
    members: Option<BTreeSet<Address>>,
    collateral: u128,
    guarantee: FinalityGuarantee,
}

impl EchoSource {
    /// An echo from a domain settled on Budlum, with the members its registry
    /// records (`None` when they cannot be derived).
    #[must_use]
    pub const fn internal(
        domain_id: u32,
        kind: &ConsensusKind,
        members: Option<BTreeSet<Address>>,
        collateral: u128,
        guarantee: FinalityGuarantee,
    ) -> Self {
        Self {
            domain_id,
            family: ConsensusFamily::of_kind(kind),
            members,
            collateral,
            guarantee,
        }
    }

    /// An echo from an external chain, verified by the adapter `spec`.
    #[must_use]
    pub const fn external(
        domain_id: u32,
        spec: &AdapterSpec,
        members: Option<BTreeSet<Address>>,
        collateral: u128,
        guarantee: FinalityGuarantee,
    ) -> Self {
        Self {
            domain_id,
            family: ConsensusFamily::of_adapter(spec),
            members,
            collateral,
            guarantee,
        }
    }

    /// The echoing domain.
    #[must_use]
    pub const fn domain_id(&self) -> u32 {
        self.domain_id
    }

    /// The derived family.
    #[must_use]
    pub const fn family(&self) -> ConsensusFamily {
        self.family
    }
}

fn find_root(parent: &mut [usize], node: usize) -> usize {
    let mut root = node;
    while parent[root] != root {
        root = parent[root];
    }
    let mut walk = node;
    while parent[walk] != root {
        let next = parent[walk];
        parent[walk] = root;
        walk = next;
    }
    root
}

fn join(parent: &mut [usize], a: usize, b: usize) {
    let ra = find_root(parent, a);
    let rb = find_root(parent, b);
    if ra != rb {
        let (low, high) = if ra < rb { (ra, rb) } else { (rb, ra) };
        parent[high] = low;
    }
}

/// Assign every echo to an independence group, keyed by domain id.
///
/// Group [`LOCAL_LANE_GROUP`] holds the local lanes, every echo whose members
/// intersect a lane, and every echo whose members cannot be derived. Echoes
/// whose members intersect one another share a group. Other groups are
/// numbered from 1 in the order of their lowest domain id, so the numbering
/// does not depend on input order.
///
/// # Errors
///
/// [`LdfError::TooManyEchoes`] above [`MAX_ECHOES`], [`LdfError::DuplicateEcho`]
/// for a repeated domain.
pub fn derive_echo_groups(
    signature: &LaneSet,
    work: &LaneSet,
    echoes: &[EchoSource],
) -> Result<BTreeMap<u32, u32>, LdfError> {
    if echoes.len() > MAX_ECHOES {
        return Err(LdfError::TooManyEchoes);
    }
    let mut sorted: Vec<&EchoSource> = echoes.iter().collect();
    sorted.sort_by_key(|echo| echo.domain_id);
    for pair in sorted.windows(2) {
        if pair[0].domain_id == pair[1].domain_id {
            return Err(LdfError::DuplicateEcho {
                domain_id: pair[0].domain_id,
            });
        }
    }
    let lanes: BTreeSet<Address> = signature
        .members()
        .union(&work.members())
        .copied()
        .collect();
    // Node 0 is the local lanes; echo `i` in domain order is node `i + 1`.
    let mut parent: Vec<usize> = (0..=sorted.len()).collect();
    for (i, echo) in sorted.iter().enumerate() {
        match &echo.members {
            Some(members) if members.is_disjoint(&lanes) => {}
            _ => join(&mut parent, 0, i + 1),
        }
        for (j, other) in sorted.iter().enumerate().skip(i + 1) {
            if let (Some(a), Some(b)) = (&echo.members, &other.members) {
                if !a.is_disjoint(b) {
                    join(&mut parent, i + 1, j + 1);
                }
            }
        }
    }
    let local_root = find_root(&mut parent, 0);
    let mut numbering: BTreeMap<usize, u32> = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for (i, echo) in sorted.iter().enumerate() {
        let root = find_root(&mut parent, i + 1);
        let group = if root == local_root {
            LOCAL_LANE_GROUP
        } else {
            let next = u32::try_from(numbering.len() + 1).map_err(|_| LdfError::TooManyEchoes)?;
            *numbering.entry(root).or_insert(next)
        };
        groups.insert(echo.domain_id, group);
    }
    Ok(groups)
}

/// The collateral the absolute break condition burns, over disjoint groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinWork {
    /// Collateral counted: one per group, summed across groups.
    pub work: u128,
    /// Disjoint groups counted, the local lanes included.
    pub population: u32,
}

/// Count collateral over disjoint groups, never twice within one.
///
/// The local lanes count `base_collateral`; every other group counts its
/// smallest echo collateral once. Two echoes in one group are one collateral,
/// two groups are two, and an echo whose group cannot be derived counts
/// nothing beyond the lanes.
///
/// `groups` is the map [`derive_echo_groups`] returned for `echoes`; an echo
/// missing from it is counted with the local lanes.
#[must_use]
pub fn derive_conjunction(
    base_collateral: u128,
    echoes: &[EchoSource],
    groups: &BTreeMap<u32, u32>,
) -> JoinWork {
    let mut per_group: BTreeMap<u32, u128> = BTreeMap::new();
    for echo in echoes {
        let group = groups
            .get(&echo.domain_id)
            .copied()
            .unwrap_or(LOCAL_LANE_GROUP);
        if group == LOCAL_LANE_GROUP {
            continue;
        }
        per_group
            .entry(group)
            .and_modify(|least| *least = (*least).min(echo.collateral))
            .or_insert(echo.collateral);
    }
    let work = per_group.values().fold(base_collateral, |sum, collateral| {
        sum.saturating_add(*collateral)
    });
    let population = u32::try_from(per_group.len())
        .unwrap_or(u32::MAX)
        .saturating_add(1);
    JoinWork { work, population }
}

/// Where a co-finality leg comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LegSource {
    /// One of the two local lanes.
    Lane(LocalLane),
    /// An echo domain.
    Echo {
        /// The echoing domain.
        domain_id: u32,
    },
}

/// One leg of a co-finality record: its source, derived family, group and guarantee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoFinalityLeg {
    /// Where the confirmation comes from.
    pub source: LegSource,
    /// The derived consensus family.
    pub family: ConsensusFamily,
    /// The independence group.
    pub group: u32,
    /// The leg's own guarantee.
    pub guarantee: FinalityGuarantee,
}

impl CoFinalityLeg {
    fn wire_bytes(&self) -> [u8; 27] {
        let (tag, value) = match self.source {
            LegSource::Lane(lane) => (0u8, u32::from(lane.wire_byte())),
            LegSource::Echo { domain_id } => (1u8, domain_id),
        };
        let mut out = [0u8; 27];
        out[0] = tag;
        out[1..5].copy_from_slice(&value.to_be_bytes());
        out[5] = self.family.wire_byte();
        out[6..10].copy_from_slice(&self.group.to_be_bytes());
        out[10..].copy_from_slice(&self.guarantee.wire_bytes());
        out
    }
}

/// What it takes to reverse a locked dual checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbsoluteBreak {
    /// Lanes in each of which at least a third of the seats must double-sign, slashably.
    pub lanes_to_double_sign: u8,
    /// The alternative: distinct hash families whose signatures must be forged.
    pub hash_families_to_forge: u8,
    /// The collateral the break burns, over disjoint groups.
    pub join: JoinWork,
}

/// The finality record of a checkpoint: its legs, its grade and the condition
/// under which it breaks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoFinality {
    /// Lane A, lane B, then echoes in domain order.
    pub legs: Vec<CoFinalityLeg>,
    /// Independent confirmations, as a grade.
    pub grade: FinalityGrade,
    /// What reversing the checkpoint takes.
    pub absolute_break: AbsoluteBreak,
}

fn grade_of_legs(legs: &[CoFinalityLeg]) -> FinalityGrade {
    let mut groups: BTreeMap<u32, bool> = BTreeMap::new();
    for leg in legs {
        if leg.group == LOCAL_LANE_GROUP {
            continue;
        }
        let differs = leg.family.differs_from_local_lanes();
        groups
            .entry(leg.group)
            .and_modify(|all| *all &= differs)
            .or_insert(differs);
    }
    if groups.values().any(|differs| *differs) {
        FinalityGrade::DualFamily
    } else {
        FinalityGrade::Dual
    }
}

impl CoFinality {
    /// Derive the record from the two lanes and the echoes, refusing lanes
    /// that are not independent.
    ///
    /// The grade is `DualFamily` when some group outside the local lanes holds
    /// only families other than theirs, and `Dual` otherwise; the reserved
    /// grades are not derived.
    ///
    /// # Errors
    ///
    /// Whatever [`check_lane_independence`] or [`derive_echo_groups`] refuses.
    pub fn derive(
        signature: &LaneSet,
        work: &LaneSet,
        base_collateral: u128,
        echoes: &[EchoSource],
    ) -> Result<Self, LdfError> {
        check_lane_independence(signature, work)?;
        let groups = derive_echo_groups(signature, work, echoes)?;
        let mut legs = Vec::with_capacity(2 + echoes.len());
        for lane in [LocalLane::Signature, LocalLane::Work] {
            legs.push(CoFinalityLeg {
                source: LegSource::Lane(lane),
                family: LOCAL_LANE_FAMILY,
                group: LOCAL_LANE_GROUP,
                guarantee: lane_guarantee(lane),
            });
        }
        let mut sorted: Vec<&EchoSource> = echoes.iter().collect();
        sorted.sort_by_key(|echo| echo.domain_id);
        for echo in sorted {
            legs.push(CoFinalityLeg {
                source: LegSource::Echo {
                    domain_id: echo.domain_id,
                },
                family: echo.family,
                group: groups
                    .get(&echo.domain_id)
                    .copied()
                    .unwrap_or(LOCAL_LANE_GROUP),
                guarantee: echo.guarantee,
            });
        }
        let grade = grade_of_legs(&legs);
        let join = derive_conjunction(base_collateral, echoes, &groups);
        Ok(Self {
            legs,
            grade,
            absolute_break: AbsoluteBreak {
                lanes_to_double_sign: 2,
                hash_families_to_forge: 2,
                join,
            },
        })
    }

    /// The guarantee of the checkpoint: the `meet` of the two lanes, unchanged
    /// by the grade and by every echo. `None` for a record without both lanes.
    #[must_use]
    pub fn guarantee(&self) -> Option<FinalityGuarantee> {
        let mut lanes = self.legs.iter().filter_map(|leg| match leg.source {
            LegSource::Lane(_) => Some(leg.guarantee),
            LegSource::Echo { .. } => None,
        });
        let first = lanes.next()?;
        let second = lanes.next()?;
        Some(first.meet(&second))
    }

    /// Independent confirmations: the two lanes plus one per echo group.
    #[must_use]
    pub fn independent_confirmations(&self) -> u32 {
        let groups: BTreeSet<u32> = self
            .legs
            .iter()
            .map(|leg| leg.group)
            .filter(|group| *group != LOCAL_LANE_GROUP)
            .collect();
        u32::try_from(groups.len())
            .unwrap_or(u32::MAX)
            .saturating_add(2)
    }

    /// Refuse a record that does not re-derive from its own legs: lane A then
    /// lane B in the local group with their own guarantees, echoes in strictly
    /// increasing domain order, groups numbered in order of first appearance,
    /// and a grade and break condition that follow from the legs.
    ///
    /// # Errors
    ///
    /// [`LdfError::MalformedCoFinality`] for any departure.
    pub fn validate(&self) -> Result<(), LdfError> {
        let malformed = Err(LdfError::MalformedCoFinality);
        if self.legs.len() < 2 || self.legs.len() > 2 + MAX_ECHOES {
            return malformed;
        }
        for (leg, lane) in self
            .legs
            .iter()
            .zip([LocalLane::Signature, LocalLane::Work])
        {
            if leg.source != LegSource::Lane(lane)
                || leg.family != LOCAL_LANE_FAMILY
                || leg.group != LOCAL_LANE_GROUP
                || leg.guarantee != lane_guarantee(lane)
            {
                return malformed;
            }
        }
        let mut previous: Option<u32> = None;
        let mut highest_group = LOCAL_LANE_GROUP;
        for leg in &self.legs[2..] {
            let LegSource::Echo { domain_id } = leg.source else {
                return malformed;
            };
            if previous.is_some_and(|p| domain_id <= p) {
                return malformed;
            }
            previous = Some(domain_id);
            if leg.group > highest_group.saturating_add(1) {
                return malformed;
            }
            highest_group = highest_group.max(leg.group);
        }
        let population = self.independent_confirmations().saturating_sub(1);
        if self.grade != grade_of_legs(&self.legs)
            || self.absolute_break.lanes_to_double_sign != 2
            || self.absolute_break.hash_families_to_forge != 2
            || self.absolute_break.join.population != population
        {
            return malformed;
        }
        Ok(())
    }

    /// The record's digest: every leg, the grade and the break condition.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let legs: Vec<[u8; 27]> = self.legs.iter().map(CoFinalityLeg::wire_bytes).collect();
        let mut tail = [0u8; 23];
        tail[0] = self.grade.discriminant();
        tail[1] = self.absolute_break.lanes_to_double_sign;
        tail[2] = self.absolute_break.hash_families_to_forge;
        tail[3..19].copy_from_slice(&self.absolute_break.join.work.to_be_bytes());
        tail[19..].copy_from_slice(&self.absolute_break.join.population.to_be_bytes());
        let mut fields: Vec<&[u8]> = Vec::with_capacity(legs.len() + 2);
        fields.push(CO_FINALITY_TAG);
        fields.extend(legs.iter().map(<[u8; 27]>::as_slice));
        fields.push(&tail);
        hash_fields_bytes(&fields)
    }
}

#[cfg(test)]
#[path = "locked_dual_finality_tests.rs"]
mod tests;
