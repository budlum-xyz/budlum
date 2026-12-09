//! `FinalityGrade` and the `CoFinality` record.
//!
//! The grade is a label for how many independent confirmations a checkpoint
//! has; it is not a security value. Two lanes do not add bits or percentages
//! of security, and no "take the stronger" join value is ever computed. The
//! `CoFinality` record keeps the legs apart and writes the absolute break
//! condition. Independence is derived, never declared: a leg's family comes
//! from its engine kind.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (`docs/pq/LDF_DESIGN.md` section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};

use crate::domain::ConsensusKind;

/// The family a leg's agreement rests on, derived from its engine kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LegFamily {
    /// A bonded quorum (the hub's two lanes, BFT and `PoS` domains).
    StakedQuorum,
    /// Proof of work.
    Work,
    /// A permissioned authority set.
    Authority,
    /// Anything else the derivation cannot place: never counted as a
    /// different family.
    Unplaced,
}

impl LegFamily {
    /// The family of an engine kind.
    #[must_use]
    pub const fn of(kind: &ConsensusKind) -> Self {
        match kind {
            ConsensusKind::PoW => Self::Work,
            ConsensusKind::PoA => Self::Authority,
            ConsensusKind::PoS | ConsensusKind::Bft => Self::StakedQuorum,
            _ => Self::Unplaced,
        }
    }

    /// Whether the family differs from the hub's lanes.
    #[must_use]
    pub const fn differs_from_hub(self) -> bool {
        matches!(self, Self::Work | Self::Authority)
    }
}

/// The grade of a finalized checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FinalityGrade {
    /// The LDF certificate: two local lanes of one source type.
    Dual,
    /// LDF and an echo from a different family.
    DualFamily,
    /// LDF and echoes from at least two domains (three domains).
    Triple,
    /// Three domains, at least one echo from a different family.
    TripleFamily,
}

/// An echo of a hub checkpoint by another domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoLeg {
    /// The echoing domain.
    pub domain_id: u64,
    /// Its family, derived from its engine kind with [`LegFamily::of`].
    pub family: LegFamily,
    /// Whether it shares the hub's engine (then it is no echo domain).
    pub shares_hub_engine: bool,
    /// Confirmations on top of the echo (proof of work counts only past the
    /// minimum).
    pub confirmations: u64,
    /// Checkpoints since the domain last echoed.
    pub age_checkpoints: u64,
    /// Validator overlap with another counted echo of the same family, in
    /// basis points.
    pub overlap_bps: u64,
}

/// The thresholds that decide whether an echo counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EchoRules {
    /// Stale after this many checkpoints.
    pub stale_checkpoints: u64,
    /// Proof-of-work confirmations required.
    pub work_min_conf: u64,
    /// Same-family echoes count separately only below this overlap.
    pub overlap_cap_bps: u64,
}

impl EchoRules {
    /// The rules the lane parameters select.
    #[must_use]
    pub fn from_params(params: &super::params::LaneParams) -> Self {
        use super::params::LaneParam;
        Self {
            stale_checkpoints: params.get(LaneParam::EchoStaleCheckpoints),
            work_min_conf: params.get(LaneParam::WorkEchoMinConf),
            overlap_cap_bps: params.get(LaneParam::OverlapCapBps),
        }
    }
}

impl FinalityGrade {
    /// The grade's wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Dual => "dual",
            Self::DualFamily => "dual-family",
            Self::Triple => "triple",
            Self::TripleFamily => "triple-family",
        }
    }
}

impl EchoLeg {
    /// Whether this echo counts toward the grade.
    #[must_use]
    pub fn counts(&self, rules: &EchoRules) -> bool {
        if self.shares_hub_engine || self.age_checkpoints > rules.stale_checkpoints {
            return false;
        }
        if self.family == LegFamily::Work && self.confirmations < rules.work_min_conf {
            return false;
        }
        self.overlap_bps < rules.overlap_cap_bps
    }
}

/// Derive the grade of an LDF-final checkpoint from its echoes. Finality
/// itself never waits for an echo: with none, the grade is `Dual`.
#[must_use]
pub fn derive_grade(echoes: &[EchoLeg], rules: &EchoRules) -> FinalityGrade {
    let counted: Vec<&EchoLeg> = echoes.iter().filter(|e| e.counts(rules)).collect();
    let diverse = counted.iter().any(|e| e.family.differs_from_hub());
    match (counted.len() >= 2, diverse) {
        (false, false) => FinalityGrade::Dual,
        (false, true) => FinalityGrade::DualFamily,
        (true, false) => FinalityGrade::Triple,
        (true, true) => FinalityGrade::TripleFamily,
    }
}

/// The verifier class a guarantee is stated for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifierClass {
    /// A validator at the tip, both lanes.
    D1,
    /// A full node inside the retention window (with sampling).
    D2,
    /// A node verifying history through deep locks.
    D3,
    /// A light client.
    D4,
}

/// The hash family a lane signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashFamily {
    /// SHAKE-256 and Keccak (signing lane, addresses, proof Merkle tree).
    ShakeKeccak,
    /// SHA-256 (work lane, ladder, header and state roots).
    Sha2,
}

/// One leg of the hub's guarantee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leg {
    /// What the leg is.
    pub name: &'static str,
    /// Its derived family.
    pub family: LegFamily,
    /// The hash family of its post-quantum signatures, for the hub lanes.
    pub hash_family: Option<HashFamily>,
    /// Whether the leg is trusted at the current alarm level.
    pub trusted: bool,
}

/// The `CoFinality` record of a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoFinality {
    /// The signing lane.
    pub signing_lane: Leg,
    /// The work lane.
    pub work_lane: Leg,
    /// The counted echo legs.
    pub echoes: Vec<EchoLeg>,
    /// The derived grade.
    pub grade: FinalityGrade,
    /// The absolute break condition.
    pub break_condition: &'static str,
    /// The verifier class the record is stated for.
    pub class: VerifierClass,
}

/// The absolute break condition of an LDF checkpoint.
pub const LDF_BREAK_CONDITION: &str =
    "at least one third slashable double signatures in each of the two lanes, \
     or a forgery in each of two distinct hash families (SHAKE-256 and SHA-256)";

impl CoFinality {
    /// The record of an LDF-final checkpoint. A hash-family alarm marks the
    /// affected lane untrusted; the record is lowered, finality is never
    /// opened to one lane.
    #[must_use]
    pub fn for_checkpoint(
        echoes: &[EchoLeg],
        rules: &EchoRules,
        class: VerifierClass,
        shake_alarm: bool,
        sha2_alarm: bool,
    ) -> Self {
        let counted: Vec<EchoLeg> = echoes.iter().copied().filter(|e| e.counts(rules)).collect();
        Self {
            signing_lane: Leg {
                name: "signing lane (BLS and BUDL)",
                family: LegFamily::StakedQuorum,
                hash_family: Some(HashFamily::ShakeKeccak),
                trusted: !shake_alarm,
            },
            work_lane: Leg {
                name: "work lane (LMS and delay ladder)",
                family: LegFamily::StakedQuorum,
                hash_family: Some(HashFamily::Sha2),
                trusted: !sha2_alarm,
            },
            grade: derive_grade(&counted, rules),
            echoes: counted,
            break_condition: LDF_BREAK_CONDITION,
            class,
        }
    }

    /// The quantum posture of the hub derived from this record: hash-based
    /// while both lanes are trusted.
    #[must_use]
    pub const fn hash_based(&self) -> bool {
        self.signing_lane.trusted && self.work_lane.trusted
    }
}
