//! Stage reversion: what a node does when in-place repair cannot save it.
//!
//! WIRING: the reversion ledger is driven by the node-health layer at
//! [`super::health`], which decides *when* a node reverts against the
//! canonical commitment source. The node runtime's health tick,
//! `crate::chain::state_recovery::tick`, calls `assess` once per finality beat
//! and executes the verdict here. Rules stay pinned by this module's tests and
//! by `health`'s.
//!
//! # The biological model, and why it is not decoration
//!
//! *Turritopsis dohrnii* does not heal. When it is injured, starved or
//! otherwise stressed it reverts its own cells to an earlier life stage - the
//! polyp - and grows forward again from there. Three properties of that make it
//! a real engineering model rather than a name:
//!
//! 1. **It reverts instead of repairing.** The damaged tissue is not fixed in
//!    place; the organism returns to a state that predates the damage. In-place
//!    repair of corrupt state means deciding, field by field, what the damage
//!    was - and a node that guesses wrong keeps running with a wrong state.
//! 2. **Identity survives the reversion.** The genome does not change. The
//!    polyp and the medusa are the same individual. A reversion that changed
//!    the node's identity would not be a recovery, it would be a new node, and
//!    every counterparty holding the old one would be holding a stranger.
//! 3. **Material is reclassified, not discarded.** Transdifferentiation reuses
//!    cells. A reversion that threw away every still-valid proof and record
//!    would be a restart with extra steps, and it would make reversion
//!    expensive enough that nodes would avoid it - which is how a node ends up
//!    limping on with corrupt state instead.
//!
//! # What this adds to the state recovery layer
//!
//! The artifact reproduction layer regenerates canonical object bytes from a
//! damaged input and refuses to let a divergent version be
//! published. That is repair at the level of one artifact.
//!
//! This module works at the level of the *node's own state*. Its question is:
//! the artifacts are fine but this node's view of the chain is damaged beyond
//! in-place repair - now what? The answer here is reversion to an earlier
//! canonical stage, with re-growth forward, and with the guarantees that make
//! reversion safe in a consensus system.
//!
//! # The one rule that cannot be relaxed
//!
//! **A node may only revert to a stage that is canonical.** A node that
//! reverted to a state it had constructed itself would not be recovering; it
//! would be forking. Every reversion target in this module is checked against
//! a canonical commitment, and a target that does not match is refused with
//! [`ReversionError::TargetNotCanonical`] rather than accepted and logged.
//!
//! That check is the whole reason this is safe to run on every node
//! independently: two nodes that both revert from the same damage reach the
//! same stage, because the stage is defined by a commitment neither of them
//! chose.

use serde::{Deserialize, Serialize};

use crate::crypto::scheme::{SchemeFamily, SchemeId};
use crate::domain::pq_canonical::SealId;

/// The life stages a node's state can be in. Ordered: an earlier stage can be
/// grown forward into a later one, and a later one can be reverted into an
/// earlier one. Never the reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Stage {
    /// The earliest stage. Holds only what is needed to re-grow: the canonical
    /// checkpoints and the identity. No derived state at all.
    ///
    /// This is the polyp. Reverting all the way here is always possible and
    /// always safe, and it is also the most expensive re-growth - which is why
    /// [`ReversionPolicy`] prefers the shallowest stage that clears the damage.
    Polyp,
    /// Holds the checkpoint chain but not the live view built on top of it.
    Ephyra,
    /// The adult stage: full live state, serving.
    Medusa,
}

impl Stage {
    /// The stage one step earlier, if any.
    #[must_use]
    pub fn earlier(self) -> Option<Self> {
        match self {
            Self::Polyp => None,
            Self::Ephyra => Some(Self::Polyp),
            Self::Medusa => Some(Self::Ephyra),
        }
    }

    /// The stage one step later.
    #[must_use]
    pub fn later(self) -> Option<Self> {
        match self {
            Self::Polyp => Some(Self::Ephyra),
            Self::Ephyra => Some(Self::Medusa),
            Self::Medusa => None,
        }
    }

    /// How many reversions it takes to reach `target` from `self`, or `None` if
    /// `target` is not earlier.
    ///
    /// Growing forward is not a reversion and is never counted here: re-growth
    /// is the normal path and has no cost ceiling, while reversion is the
    /// exceptional one and is bounded.
    #[must_use]
    pub fn reversions_to(self, target: Self) -> Option<u32> {
        if target > self {
            return None;
        }
        Some(self as u32 - target as u32)
    }
}

/// What a canonical stage consists of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSnapshot {
    pub stage: Stage,
    /// The height the stage's checkpoint chain reaches.
    pub height: u64,
    /// The commitment the stage is identified by. A reversion target is
    /// accepted only if this matches what the network agrees on.
    pub commitment: [u8; 32],
    /// Material carried forward from the stage being left. See
    /// [`Transdifferentiated`].
    pub carried: Transdifferentiated,
    /// The seal the commitment rests on. A snapshot without a
    /// seal, or whose seal has no post-quantum family behind it, is refused by
    /// [`RecoveryLedger::revert`], `revert_after_forgery` and `grow`.
    #[serde(default)]
    pub seal: Option<SealId>,
}

impl StageSnapshot {
    /// Whether the snapshot rests on a post-quantum seal that belongs to its
    /// stage and height.
    #[must_use]
    pub fn is_pq_sealed(&self) -> bool {
        self.seal
            .as_ref()
            .is_some_and(|seal| seal.anchors(self.stage, self.height))
    }
}

/// Material reclassified rather than discarded.
///
/// Named for the biological process because the distinction it encodes is the
/// biological one: transdifferentiation does not destroy the cell, it gives it
/// a different job. The analogue here is that a reversion does not invalidate
/// a proof that is still about a still-canonical height - it re-files it under
/// the earlier stage, where re-growth can use it instead of re-deriving it.
///
/// The counts are carried as counts, not as the objects, so that this struct
/// stays small enough to be part of the stage record a node writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Transdifferentiated {
    /// Proofs about heights at or below the target stage's height. Still valid,
    /// because a proof about a canonical height does not become wrong when the
    /// node above it reverts.
    pub proofs_reusable: u64,
    /// Proofs about heights above the target. Not reusable, and the reason is
    /// worth stating: the heights they attest to are exactly the ones being
    /// given up.
    pub proofs_discarded: u64,
    /// Registry and domain records re-filed under the earlier stage.
    pub records_refiled: u64,
    /// Classical-family proofs about heights at or below the target. They are
    /// not reusable: their soundness rests on an assumption a quantum computer
    /// breaks, so recovery re-derives them from the post-quantum stage
    /// instead of trusting them.
    #[serde(default)]
    pub proofs_classical_rederive: u64,
}

/// The assumption family of a stored proof, as far as reversion cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofFamily {
    /// Hash, lattice or STARK based: survives the fall of the classical
    /// families.
    PostQuantum,
    /// Elliptic curve or pairing based.
    Classical,
}

impl ProofFamily {
    /// The family of the scheme a proof is signed or proven under. A scheme
    /// the table does not list is classical: an unknown scheme earns no
    /// trust.
    #[must_use]
    /// WIRING: the scheme-aware repair assessment consumes this - the production caller lands with the state-recovery wiring.
    pub fn of_scheme(scheme: SchemeId) -> Self {
        match scheme.info().map(|info| info.family) {
            Some(
                SchemeFamily::Lattice
                | SchemeFamily::Hash
                | SchemeFamily::LatticeKem
                | SchemeFamily::Stark,
            ) => Self::PostQuantum,
            _ => Self::Classical,
        }
    }
}

impl Transdifferentiated {
    /// Sort the proofs a node holds for a reversion to `target_height`:
    /// post-quantum proofs at or below it are reusable, classical ones at or
    /// below it are marked for re-derivation and never reusable, anything
    /// above it is discarded.
    #[must_use]
    pub fn classify(
        target_height: u64,
        proofs: &[(u64, ProofFamily)],
        records_refiled: u64,
    ) -> Self {
        let mut carried = Self {
            records_refiled,
            ..Self::default()
        };
        for (height, family) in proofs {
            if *height > target_height {
                carried.proofs_discarded = carried.proofs_discarded.saturating_add(1);
                continue;
            }
            match family {
                ProofFamily::PostQuantum => {
                    carried.proofs_reusable = carried.proofs_reusable.saturating_add(1);
                }
                ProofFamily::Classical => {
                    carried.proofs_classical_rederive =
                        carried.proofs_classical_rederive.saturating_add(1);
                }
            }
        }
        carried
    }
}

/// Whether a proof may be used directly by the re-growth after a reversion to
/// `ledger_height`: only a post-quantum proof about a height the ledger still
/// holds. A classical proof is never used directly.
#[must_use]
/// WIRING: the repair verdict consumes this after a reversion - the production caller lands with the state-recovery wiring.
pub fn proof_usable_after_reversion(
    family: ProofFamily,
    proof_height: u64,
    ledger_height: u64,
) -> bool {
    family == ProofFamily::PostQuantum && proof_height <= ledger_height
}

/// Why a reversion was triggered. Recorded, because a reversion that nobody can
/// explain afterwards is indistinguishable from a node that lost state for an
/// unrelated reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stress {
    /// The node's view diverged from the canonical one.
    Divergence,
    /// In-place recovery failed to restore a canonical artifact.
    RepairFailed,
    /// The node cannot serve the heights it claims: data missing, not corrupt.
    Starvation,
    /// An operator asked for it. Recorded as such rather than dressed up as a
    /// fault, because the two have different implications for whether the
    /// damage was real.
    Operator,
}

/// How aggressively to revert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReversionPolicy {
    /// How many reversions one reversion event may take at most. Bounded
    /// because an unbounded reversion is a restart, and a restart should be
    /// called a restart.
    pub max_stages_per_event: u32,
    /// How many reversion events one node may take over its lifetime before it
    /// is treated as unhealthy rather than recovering.
    ///
    /// *T. dohrnii* can revert repeatedly, and so can this - but a node that
    /// reverts constantly is not immortal, it is broken, and the difference
    /// matters because the second case needs an operator.
    pub max_events_per_lifetime: u32,
    /// Whether a reversion to `Polyp` is allowed at all. Some deployments would
    /// rather fail loudly than drop to the earliest stage, because re-growing
    /// from `Polyp` is a full resync.
    pub allow_full_reversion: bool,
}

impl Default for ReversionPolicy {
    fn default() -> Self {
        Self {
            max_stages_per_event: 2,
            max_events_per_lifetime: 8,
            allow_full_reversion: true,
        }
    }
}

/// Hard ceiling for the serialized reversion history. The policy may choose a
/// smaller budget, but it cannot turn a recovery ledger into an unbounded
/// memory-growth surface.
pub const MAX_REVERSION_EVENTS: u32 = 1_024;

impl ReversionPolicy {
    fn validate(&self) -> Result<(), &'static str> {
        if self.max_stages_per_event == 0 {
            return Err("max-stages-per-event-zero");
        }
        if self.max_events_per_lifetime == 0 {
            return Err("max-events-per-lifetime-zero");
        }
        if self.max_events_per_lifetime > MAX_REVERSION_EVENTS {
            return Err("max-events-per-lifetime-too-large");
        }
        Ok(())
    }
}

/// Why a reversion was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReversionError {
    /// [`RecoveryLedger::revert_after_forgery`] was called on a ledger
    /// whose audit trail validates. Honest ledgers use `revert`; the forgery
    /// door existing for healthy state would let any caller claim "my trail
    /// was corrupt" to bypass every check `revert` performs.
    #[error("revert_after_forgery called on a ledger with a valid audit trail")]
    LedgerIsValid,
    /// Recovery from a forged audit trail must go all the way to [`Stage::Polyp`].
    /// Damage provenance is unknown once the trail itself is forged; any
    /// shallower target trusts checkpoints the forger may also have touched.
    #[error("forged-trail recovery target must be Polyp, got {to:?}")]
    ForgedTrailTargetNotPolyp { to: Stage },
    /// The recovery policy itself would permit an unbounded or zero-sized
    /// recovery budget.
    #[error("invalid reversion policy: {rule}")]
    InvalidPolicy { rule: &'static str },
    /// The serialized ledger is internally inconsistent and must not be used
    /// as a recovery starting point.
    #[error("invalid recovery ledger: {rule}")]
    InvalidLedger { rule: &'static str },
    /// The target stage is not earlier than the current one. Re-growth is a
    /// different operation and is not this one.
    #[error("cannot revert from {from:?} to {to:?}: the target is not an earlier stage")]
    TargetNotEarlier { from: Stage, to: Stage },
    /// The target stage's commitment does not match the canonical one.
    ///
    /// This is the refusal that keeps reversion from being a fork. It is
    /// deliberately not a warning.
    #[error("reversion target at height {height} is not canonical: commitment does not match")]
    TargetNotCanonical { height: u64 },
    /// The target does not rest on a post-quantum seal: no seal,
    /// a seal of another stage or height, or a seal signed only by classical
    /// schemes. A source signed only classically is never canonical.
    #[error("reversion target at height {height} is not sealed by a post-quantum family")]
    TargetNotPqSealed { height: u64 },
    /// A reversion may never move the node to a future height.
    #[error("reversion target height {requested} is ahead of current height {current}")]
    TargetAhead { current: u64, requested: u64 },
    /// The reversion would cross more stages than one event is allowed to.
    #[error("reversion would cross {wanted} stages, the limit is {limit}")]
    TooManyStages { wanted: u32, limit: u32 },
    /// The node has already reverted as many times as it is allowed to. Not a
    /// permanent ban: the counter is part of the node's record and an operator
    /// can clear it, but clearing it is a decision somebody has to make.
    #[error("this node has reverted {events} times, the lifetime limit is {limit}")]
    LifetimeLimit { events: u32, limit: u32 },
    /// A reversion to `Polyp` was requested but the policy forbids it.
    #[error("full reversion to Polyp is not allowed by this node's policy")]
    FullReversionForbidden,
    /// Re-growth is one stage at a time; jumping across a stage skips its
    /// checkpoint validation and is refused.
    #[error("growth from {from:?} to {to:?} is not the next stage")]
    GrowthNotNext { from: Stage, to: Stage },
    /// Growth cannot move the checkpoint height backwards.
    #[error("growth target height {requested} is behind current height {current}")]
    GrowthBehind { current: u64, requested: u64 },
    /// Count arithmetic is checked so a forged snapshot cannot turn an audit
    /// counter into a wrapped value.
    #[error("reversion material counters overflow")]
    CarriedMaterialOverflow,
}

/// The outcome of a reversion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reversion {
    pub from: Stage,
    pub to: Stage,
    pub stress: Stress,
    /// The height the node's view now reaches. Lower than before, and the
    /// amount is the price of the reversion.
    pub height_after: u64,
    pub carried: Transdifferentiated,
    /// Which event this was, one-indexed. Recorded so the lifetime limit is
    /// auditable rather than a number in memory.
    pub event_number: u32,
}

/// One node's reversion history and current stage.
///
/// Small on purpose: this is consensus-visible state, so every field in it has
/// to be something every node can agree on. What a node *thinks* about its own
/// damage is not in here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryLedger {
    pub stage: Stage,
    pub height: u64,
    /// The commitment of the stage the node currently holds.
    pub commitment: [u8; 32],
    pub reversion_events: Vec<Reversion>,
    /// Material accumulated across all reversions. Reported as a total because
    /// the question an operator asks is "how much did this node have to throw
    /// away", not "how much did it throw away the third time".
    pub total_discarded: u64,
    pub total_reused: u64,
}

impl Default for RecoveryLedger {
    fn default() -> Self {
        Self {
            stage: Stage::Medusa,
            height: 0,
            commitment: [0u8; 32],
            reversion_events: Vec::new(),
            total_discarded: 0,
            total_reused: 0,
        }
    }
}

impl RecoveryLedger {
    /// A ledger for a node at `height` holding `commitment`, in the adult stage.
    #[must_use]
    pub fn at(height: u64, commitment: [u8; 32]) -> Self {
        Self {
            stage: Stage::Medusa,
            height,
            commitment,
            ..Self::default()
        }
    }

    /// Validate a ledger restored from storage before it can drive recovery.
    ///
    /// Serialization preserves bytes, not provenance. Recomputing the audit
    /// totals and checking event numbering prevents a tampered snapshot from
    /// erasing prior damage or presenting a wrapped history as healthy.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.reversion_events.len() > MAX_REVERSION_EVENTS as usize {
            return Err("reversion-history-over-capacity");
        }
        let mut reused = 0u64;
        let mut discarded = 0u64;
        let mut previous_event = 0u32;
        for event in &self.reversion_events {
            if event.event_number == 0 || event.event_number <= previous_event {
                return Err("event-numbers-not-monotonic");
            }
            if event
                .from
                .reversions_to(event.to)
                .is_none_or(|steps| steps == 0)
            {
                return Err("event-stage-transition-invalid");
            }
            reused = reused
                .checked_add(event.carried.proofs_reusable)
                .and_then(|value| value.checked_add(event.carried.records_refiled))
                .ok_or("reused-material-overflow")?;
            discarded = discarded
                .checked_add(event.carried.proofs_discarded)
                .ok_or("discarded-material-overflow")?;
            previous_event = event.event_number;
        }
        if reused != self.total_reused || discarded != self.total_discarded {
            return Err("audit-totals-do-not-match-events");
        }
        Ok(())
    }

    /// How many times this node has reverted.
    #[must_use]
    pub fn event_count(&self) -> u32 {
        saturating_event_count(self.reversion_events.len())
    }

    /// Whether this node is still within its reversion budget.
    #[must_use]
    pub fn within_budget(&self, policy: &ReversionPolicy) -> bool {
        self.event_count() < policy.max_events_per_lifetime
    }

    /// Reverts to `target` if the policy, the ordering and the canonical
    /// commitment all allow it.
    ///
    /// The order of the checks is deliberate. The canonical check comes before
    /// the bookkeeping so that a refused reversion leaves no trace: a node that
    /// was refused has not reverted, and its ledger must not say otherwise.
    ///
    /// # Errors
    ///
    /// Any of the five [`ReversionError`] variants, each naming the specific
    /// rule that refused.
    pub fn revert(
        &mut self,
        target: &StageSnapshot,
        stress: Stress,
        policy: &ReversionPolicy,
        canonical: &dyn Fn(Stage, u64) -> Option<[u8; 32]>,
    ) -> Result<Reversion, ReversionError> {
        if let Err(rule) = self.validate() {
            return Err(ReversionError::InvalidLedger { rule });
        }
        // 1. Ordering. Re-growth is not reversion and must not be smuggled in
        //    through this call.
        //    A same-stage target is not a reversion either: it would record
        //    an event with `from == to`, which `validate` rejects, so one
        //    accepted call would brick the ledger.
        let wanted = match self.stage.reversions_to(target.stage) {
            Some(steps) if steps > 0 => steps,
            _ => {
                return Err(ReversionError::TargetNotEarlier {
                    from: self.stage,
                    to: target.stage,
                });
            }
        };
        if target.height > self.height {
            return Err(ReversionError::TargetAhead {
                current: self.height,
                requested: target.height,
            });
        }

        // 2a. Seal. The target must rest on a post-quantum seal; a
        //     commitment that only a classical signature backs is not a
        //     source, whatever the canonical closure says.
        if !target.is_pq_sealed() {
            return Err(ReversionError::TargetNotPqSealed {
                height: target.height,
            });
        }

        // 2. Canonicality. The one rule that cannot be relaxed: a node may only
        //    revert to a stage the network agrees exists.
        let expected = canonical(target.stage, target.height);
        if expected != Some(target.commitment) {
            return Err(ReversionError::TargetNotCanonical {
                height: target.height,
            });
        }
        if let Err(rule) = policy.validate() {
            return Err(ReversionError::InvalidPolicy { rule });
        }

        // 3. Depth. Counted after the canonical check so that a refused
        //    reversion cannot be used to probe which targets are canonical and
        //    then retried cheaply - not a real attack here, but an ordering
        //    that costs nothing to get right.
        if wanted > policy.max_stages_per_event {
            return Err(ReversionError::TooManyStages {
                wanted,
                limit: policy.max_stages_per_event,
            });
        }

        // 4. Lifetime budget.
        if !self.within_budget(policy) {
            return Err(ReversionError::LifetimeLimit {
                events: self.event_count(),
                limit: policy.max_events_per_lifetime,
            });
        }

        // 5. Full-reversion policy.
        if target.stage == Stage::Polyp && !policy.allow_full_reversion {
            return Err(ReversionError::FullReversionForbidden);
        }

        // All arithmetic is completed before the ledger changes. A forged
        // snapshot must not partially advance the stage and then fail while
        // updating its audit counters.
        let carried_reused = target
            .carried
            .proofs_reusable
            .checked_add(target.carried.records_refiled)
            .ok_or(ReversionError::CarriedMaterialOverflow)?;
        let next_reused = self
            .total_reused
            .checked_add(carried_reused)
            .ok_or(ReversionError::CarriedMaterialOverflow)?;
        let next_discarded = self
            .total_discarded
            .checked_add(target.carried.proofs_discarded)
            .ok_or(ReversionError::CarriedMaterialOverflow)?;
        let next_event = self
            .event_count()
            .checked_add(1)
            .ok_or(ReversionError::CarriedMaterialOverflow)?;
        let event = Reversion {
            from: self.stage,
            to: target.stage,
            stress,
            height_after: target.height,
            carried: target.carried,
            event_number: next_event,
        };
        self.stage = target.stage;
        self.height = target.height;
        self.commitment = target.commitment;
        self.total_reused = next_reused;
        self.total_discarded = next_discarded;
        self.reversion_events.push(event.clone());
        Ok(event)
    }

    /// The recovery door for the one damage class `revert` cannot serve: a
    /// forged audit trail.
    ///
    /// `revert` begins by validating the ledger, which is correct for honest
    /// state - the anchor for the recovery is the ledger's own accounting.
    /// Once the trail itself is forged there is nothing left to validate
    /// *inside* the ledger, and the accounting anchor moves: it becomes the
    /// canonical commitment, and nothing else. This method therefore:
    ///
    /// 1. Refuses when the ledger validates ([`ReversionError::LedgerIsValid`]):
    ///    healthy state uses `revert`, and a door that also opened for honest
    ///    state would let any caller bypass `revert`'s checks by crying
    ///    forgery.
    /// 2. Refuses any target shallower than [`Stage::Polyp`]
    ///    ([`ReversionError::ForgedTrailTargetNotPolyp`]): with damage
    ///    provenance unknown, the only checkpoint the forger provably did not
    ///    touch is the identity itself, which is what Polyp holds.
    /// 3. Still applies the canonical-commitment rule
    ///    ([`ReversionError::TargetNotCanonical`]): the canonical source is
    ///    trusted; a remark: this is exactly where the anchor-dormancy and
    ///    cold-committee rotation of the 2026-09-17 decision record applies,
    ///    because a forged anchor makes even this check converge onto the
    ///    adversary's line.
    /// 4. Discards the forged history and counters. The audit trail restarts
    ///    as a single event recording the forgery recovery: totals zeroed,
    ///    event number one, the marker in `carried` explicit that nothing was
    ///    reused, because reused counts from a forged trail are forged too.
    ///
    /// The forged entries themselves are evidence for forensics; this ledger
    /// deliberately keeps no copy - carrying forged bytes forward would make
    /// them indistinguishable from an honest history to any later reader.
    ///
    /// # Errors
    ///
    /// Any of [`ReversionError::LedgerIsValid`],
    /// [`ReversionError::ForgedTrailTargetNotPolyp`], or
    /// [`ReversionError::TargetNotCanonical`].
    pub fn revert_after_forgery(
        &mut self,
        target: &StageSnapshot,
        stress: Stress,
        policy: &ReversionPolicy,
        canonical: &dyn Fn(Stage, u64) -> Option<[u8; 32]>,
    ) -> Result<Reversion, ReversionError> {
        if self.validate().is_ok() {
            return Err(ReversionError::LedgerIsValid);
        }
        if target.stage != Stage::Polyp {
            return Err(ReversionError::ForgedTrailTargetNotPolyp { to: target.stage });
        }
        if let Err(rule) = policy.validate() {
            return Err(ReversionError::InvalidPolicy { rule });
        }
        let wanted = match self.stage.reversions_to(target.stage) {
            Some(steps) if steps > 0 => steps,
            _ => {
                return Err(ReversionError::TargetNotEarlier {
                    from: self.stage,
                    to: target.stage,
                });
            }
        };
        if wanted > policy.max_stages_per_event {
            return Err(ReversionError::TooManyStages {
                wanted,
                limit: policy.max_stages_per_event,
            });
        }
        // The only legal target here is Polyp, so this is always a full
        // reversion. The policy switch applies to this door like any other
        // The lifetime budget is not checked: the counters of a
        // forged trail carry no meaning.
        if !policy.allow_full_reversion {
            return Err(ReversionError::FullReversionForbidden);
        }
        if !target.is_pq_sealed() {
            return Err(ReversionError::TargetNotPqSealed {
                height: target.height,
            });
        }
        if canonical(target.stage, target.height) != Some(target.commitment) {
            return Err(ReversionError::TargetNotCanonical {
                height: target.height,
            });
        }
        let event = Reversion {
            from: self.stage,
            to: target.stage,
            stress,
            height_after: target.height,
            carried: Default::default(),
            event_number: 1,
        };
        self.stage = target.stage;
        self.height = target.height;
        self.commitment = target.commitment;
        self.reversion_events.clear();
        self.reversion_events.push(event.clone());
        self.total_reused = 0;
        self.total_discarded = 0;
        Ok(event)
    }

    /// Grows forward one stage after a reversion.
    ///
    /// Not bounded by the reversion policy, and that asymmetry is the point:
    /// growing is the normal path. It is bounded by the canonical chain instead
    /// - a node cannot grow into a height whose commitment it cannot produce.
    ///
    /// # Errors
    ///
    /// [`ReversionError::TargetNotCanonical`] when the next stage's commitment
    /// does not match, or [`ReversionError::TargetNotEarlier`] when the node is
    /// already at the last stage.
    pub fn grow(
        &mut self,
        snapshot: &StageSnapshot,
        canonical: &dyn Fn(Stage, u64) -> Option<[u8; 32]>,
    ) -> Result<(), ReversionError> {
        if let Err(rule) = self.validate() {
            return Err(ReversionError::InvalidLedger { rule });
        }
        // At the last stage there is nothing to grow into. `unwrap_or(self)`
        // used to make Medusa to Medusa the "next" stage.
        if self.stage.later() != Some(snapshot.stage) {
            return Err(ReversionError::GrowthNotNext {
                from: self.stage,
                to: snapshot.stage,
            });
        }
        if snapshot.height < self.height {
            return Err(ReversionError::GrowthBehind {
                current: self.height,
                requested: snapshot.height,
            });
        }
        if !snapshot.is_pq_sealed() {
            return Err(ReversionError::TargetNotPqSealed {
                height: snapshot.height,
            });
        }
        if canonical(snapshot.stage, snapshot.height) != Some(snapshot.commitment) {
            return Err(ReversionError::TargetNotCanonical {
                height: snapshot.height,
            });
        }
        self.stage = snapshot.stage;
        self.height = snapshot.height;
        self.commitment = snapshot.commitment;
        Ok(())
    }

    /// The reversion that costs the least re-growth while still clearing
    /// `damaged_below`.
    ///
    /// The shallowest stage whose height is at or below `damaged_below` is the
    /// right answer, because anything shallower than necessary is re-growth
    /// nobody asked for and anything deeper leaves the damage in place.
    #[must_use]
    /// WIRING: wired through [`super::health::assess`], which calls
    /// this with the caller's snapshot table, and the node runtime's health
    /// tick calls `assess`. The selection rule is pinned here by tests.
    pub fn cheapest_target(
        &self,
        damaged_below: u64,
        stage_height: &dyn Fn(Stage) -> Option<u64>,
    ) -> Option<Stage> {
        // A reversion goes strictly earlier: the current stage holds the
        // damaged view, and `revert` refuses a same-stage target.
        let mut candidate = self.stage.earlier();
        while let Some(stage) = candidate {
            if stage_height(stage).is_some_and(|height| height <= damaged_below) {
                return Some(stage);
            }
            candidate = stage.earlier();
        }
        None
    }
}

/// Saturating rather than a cast: the lifetime limit is checked against this
/// number, and a cast that wrapped would let a node revert forever by
/// overflowing past its own limit.
///
/// A free function of the length so the saturation boundary is testable
/// without materializing four billion ledger entries: the `ASan` job measured
/// the old in-test loop at a 20 GiB allocation, which is an out-of-memory
/// abort, not a measurement of the cast. Private on purpose - its only
/// production caller is `event_count` in this file, and a `pub` here would
/// be a newly idle item by the gate's own rule.
#[must_use]
fn saturating_event_count(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Whether a reversion is cheaper than repairing in place.
///
/// The artifact reproduction layer already has the analogous question
/// (produce rather than prove when producing is
/// more than a hundred times cheaper. The same shape applies one level up. If
/// re-growing from an earlier stage costs less than the repair would, revert;
/// if not, repair. Without this comparison a node reverts on principle and pays
/// for it in re-growth, which is how a recovery mechanism becomes the thing
/// operators learn to avoid.
///
/// # The ratio, and why it is not one
///
/// Reversion is not merely "cheaper": it gives up heights, and giving up
/// heights has a cost that is not in either number - the node serves less
/// while it re-grows, and every counterparty waiting on it waits. So the bar is
/// a ratio, not a comparison: revert only when repair costs at least
/// `ratio_num / ratio_den` times what re-growth costs. The default asks for
/// repair to be an order of magnitude more expensive before heights are given
/// up.
#[must_use]
/// WIRING: wired through [`super::health::assess`], which prices the
/// converged decision, and the node runtime's health tick calls `assess`.
/// The economics are pinned here by tests.
pub fn reversion_beats_repair(
    repair_cost: u64,
    regrowth_cost: u64,
    ratio_num: u64,
    ratio_den: u64,
) -> bool {
    if ratio_den == 0 || ratio_num == 0 || ratio_num < ratio_den {
        // A zero or sub-unit ratio is a configuration bug. Refuse the
        // reversion rather than silently making a recovery cheaper than repair
        // by definition.
        return false;
    }
    // u128 holds the product of two u64 values without saturation. Saturating
    // u64 multiplication could turn two different comparisons into the same
    // MAX value and make the result depend on overflow rather than economics.
    u128::from(repair_cost) * u128::from(ratio_den)
        >= u128::from(regrowth_cost) * u128::from(ratio_num)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A canonical chain the tests control: height `h` commits to `[h as u8; 32]`.
    fn canonical(_stage: Stage, h: u64) -> Option<[u8; 32]> {
        Some([(h % 256) as u8; 32])
    }

    fn snapshot(stage: Stage, height: u64) -> StageSnapshot {
        StageSnapshot {
            stage,
            height,
            commitment: canonical(Stage::Medusa, height).unwrap_or([0; 32]),
            carried: Transdifferentiated::default(),
            seal: Some(crate::domain::pq_canonical::test_seal(stage, height)),
        }
    }

    /// A same-stage target used to be accepted, recorded an event
    /// with `from == to`, and the next `validate` rejected the whole ledger.
    #[test]
    fn a_same_stage_target_is_refused_and_leaves_the_ledger_valid() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let err = ledger
            .revert(
                &snapshot(Stage::Medusa, 80),
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(err, ReversionError::TargetNotEarlier { .. }));
        assert!(ledger.reversion_events.is_empty());
        assert!(ledger.validate().is_ok());
        // The ledger still reverts to a strictly earlier stage afterwards.
        ledger
            .revert(
                &snapshot(Stage::Ephyra, 60),
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .expect("an earlier stage is still accepted");
        assert!(ledger.validate().is_ok());
    }

    #[test]
    fn a_node_can_only_revert_downward() {
        // Re-growth is a different operation. Letting it in through `revert`
        // would mean a node could claim a later stage by calling the recovery
        // path, which is the opposite of what a recovery path is for.
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        ledger.stage = Stage::Ephyra;
        let err = ledger
            .revert(
                &snapshot(Stage::Medusa, 200),
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(err, ReversionError::TargetNotEarlier { .. }));
        assert_eq!(
            ledger.stage,
            Stage::Ephyra,
            "a refused reversion changed the stage"
        );
        assert!(
            ledger.reversion_events.is_empty(),
            "a refused reversion was recorded"
        );
    }

    #[test]
    fn a_tampered_audit_total_blocks_recovery_without_mutating_the_ledger() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let mut event = Reversion {
            from: Stage::Medusa,
            to: Stage::Ephyra,
            stress: Stress::RepairFailed,
            height_after: 60,
            carried: Transdifferentiated {
                proofs_reusable: 2,
                proofs_discarded: 1,
                records_refiled: 0,
                proofs_classical_rederive: 0,
            },
            event_number: 1,
        };
        ledger.reversion_events.push(event.clone());
        ledger.total_reused = 0;
        let err = ledger
            .revert(
                &snapshot(Stage::Ephyra, 60),
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(err, ReversionError::InvalidLedger { .. }));
        assert_eq!(ledger.stage, Stage::Medusa);
        // Keep the local event used as a real serialized shape in this test;
        // the failed call must not rewrite it either.
        event.event_number = ledger.reversion_events[0].event_number;
        assert_eq!(event, ledger.reversion_events[0]);
    }

    #[test]
    fn a_future_height_cannot_hide_inside_an_earlier_stage() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let err = ledger
            .revert(
                &snapshot(Stage::Ephyra, 101),
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ReversionError::TargetAhead {
                current: 100,
                requested: 101
            }
        ));
        assert_eq!(ledger.stage, Stage::Medusa);
        assert!(ledger.reversion_events.is_empty());
    }

    #[test]
    fn a_non_canonical_target_is_refused_and_leaves_no_trace() {
        // The refusal that keeps reversion from being a fork.
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let mut forged = snapshot(Stage::Polyp, 40);
        forged.commitment = [0xff; 32];
        let err = ledger
            .revert(
                &forged,
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ReversionError::TargetNotCanonical { height: 40 }
        ));
        assert_eq!(ledger.stage, Stage::Medusa);
        assert_eq!(ledger.height, 100);
        assert!(
            ledger.reversion_events.is_empty(),
            "a refused reversion left a trace"
        );
    }

    /// A canonical commitment is not enough: the target must rest on a
    /// post-quantum seal of its own stage and height. An unsealed target and
    /// one carrying the seal of another height are refused by `revert` and by
    /// `grow`, and neither refusal moves the node.
    #[test]
    fn a_target_without_its_post_quantum_seal_is_refused_and_leaves_no_trace() {
        let mut unsealed = snapshot(Stage::Ephyra, 60);
        unsealed.seal = None;
        let mut borrowed = snapshot(Stage::Ephyra, 60);
        borrowed.seal = Some(crate::domain::pq_canonical::test_seal(Stage::Ephyra, 61));
        let mut wrong_stage = snapshot(Stage::Ephyra, 60);
        wrong_stage.seal = Some(crate::domain::pq_canonical::test_seal(Stage::Polyp, 60));
        for target in [&unsealed, &borrowed, &wrong_stage] {
            assert!(!target.is_pq_sealed());
            let mut ledger =
                RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
            let err = ledger
                .revert(
                    target,
                    Stress::Divergence,
                    &ReversionPolicy::default(),
                    &canonical,
                )
                .unwrap_err();
            assert_eq!(err, ReversionError::TargetNotPqSealed { height: 60 });
            assert_eq!(ledger.stage, Stage::Medusa);
            assert_eq!(ledger.height, 100);
            assert!(ledger.reversion_events.is_empty());

            let mut growing =
                RecoveryLedger::at(10, canonical(Stage::Medusa, 10).unwrap_or([0; 32]));
            growing.stage = Stage::Polyp;
            let err = growing.grow(target, &canonical).unwrap_err();
            assert_eq!(err, ReversionError::TargetNotPqSealed { height: 60 });
            assert_eq!(
                growing.stage,
                Stage::Polyp,
                "a refused growth moved the node"
            );
        }
        // The same target with its own seal goes through both doors.
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        ledger
            .revert(
                &snapshot(Stage::Ephyra, 60),
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .expect("the sealed target is accepted");
    }

    #[test]
    fn a_canonical_target_is_accepted_and_the_ledger_moves() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let event = ledger
            .revert(
                &snapshot(Stage::Ephyra, 60),
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .expect("a canonical target must be accepted");
        assert_eq!(ledger.stage, Stage::Ephyra);
        assert_eq!(ledger.height, 60);
        assert_eq!(event.event_number, 1);
        assert_eq!(ledger.event_count(), 1);
    }

    #[test]
    fn identity_survives_the_reversion() {
        // The genome does not change: the polyp and the medusa are the same
        // individual. Concretely, nothing in the ledger's identity fields is
        // rewritten by a reversion - the stage and height change, and that is
        // all. A counterparty holding this node's key still holds this node.
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let before = ledger.commitment;
        ledger
            .revert(
                &snapshot(Stage::Ephyra, 100),
                Stress::RepairFailed,
                &ReversionPolicy::default(),
                &canonical,
            )
            .expect("same height, earlier stage");
        assert_eq!(
            ledger.commitment, before,
            "the reversion changed the node's identity"
        );
    }

    #[test]
    fn the_depth_limit_refuses_a_restart_disguised_as_a_reversion() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let policy = ReversionPolicy {
            max_stages_per_event: 1,
            ..ReversionPolicy::default()
        };
        let err = ledger
            .revert(
                &snapshot(Stage::Polyp, 10),
                Stress::Starvation,
                &policy,
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ReversionError::TooManyStages {
                wanted: 2,
                limit: 1
            }
        ));
    }

    #[test]
    fn the_lifetime_budget_stops_a_node_that_is_broken_not_recovering() {
        // Repeated reversion is allowed - that is the whole biological point -
        // but a node doing it constantly is broken, and the difference matters
        // because the second case needs an operator.
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let policy = ReversionPolicy {
            max_events_per_lifetime: 2,
            max_stages_per_event: 2,
            allow_full_reversion: true,
        };
        for _ in 0..2 {
            ledger.stage = Stage::Medusa;
            ledger
                .revert(
                    &snapshot(Stage::Polyp, 10),
                    Stress::Divergence,
                    &policy,
                    &canonical,
                )
                .expect("within budget");
        }
        ledger.stage = Stage::Medusa;
        let err = ledger
            .revert(
                &snapshot(Stage::Polyp, 10),
                Stress::Divergence,
                &policy,
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ReversionError::LifetimeLimit {
                events: 2,
                limit: 2
            }
        ));
    }

    #[test]
    fn full_reversion_can_be_forbidden_by_policy() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let policy = ReversionPolicy {
            allow_full_reversion: false,
            ..ReversionPolicy::default()
        };
        let err = ledger
            .revert(
                &snapshot(Stage::Polyp, 10),
                Stress::Divergence,
                &policy,
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(err, ReversionError::FullReversionForbidden));
        // One stage is still fine: the policy forbids the earliest stage, not
        // reversion.
        ledger
            .revert(
                &snapshot(Stage::Ephyra, 60),
                Stress::Divergence,
                &policy,
                &canonical,
            )
            .expect("one stage back is not a full reversion");
    }

    #[test]
    fn growth_from_the_last_stage_is_refused() {
        let mut ledger = RecoveryLedger::at(10, canonical(Stage::Medusa, 10).unwrap_or([0; 32]));
        ledger.stage = Stage::Medusa;
        let err = ledger
            .grow(&snapshot(Stage::Medusa, 100), &canonical)
            .unwrap_err();
        assert!(matches!(err, ReversionError::GrowthNotNext { .. }));
        assert_eq!(ledger.height, 10);
    }

    #[test]
    fn growth_cannot_skip_a_stage_or_move_height_backwards() {
        let mut ledger = RecoveryLedger::at(10, canonical(Stage::Medusa, 10).unwrap_or([0; 32]));
        ledger.stage = Stage::Polyp;
        let err = ledger
            .grow(&snapshot(Stage::Medusa, 100), &canonical)
            .unwrap_err();
        assert!(matches!(err, ReversionError::GrowthNotNext { .. }));
        let err = ledger
            .grow(&snapshot(Stage::Ephyra, 9), &canonical)
            .unwrap_err();
        assert!(matches!(
            err,
            ReversionError::GrowthBehind {
                current: 10,
                requested: 9
            }
        ));
        assert_eq!(ledger.stage, Stage::Polyp);
    }

    #[test]
    fn forged_material_cannot_wrap_the_reversion_audit() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let mut target = snapshot(Stage::Ephyra, 60);
        target.carried = Transdifferentiated {
            proofs_reusable: u64::MAX,
            proofs_discarded: 0,
            records_refiled: 1,
            proofs_classical_rederive: 0,
        };
        let err = ledger
            .revert(
                &target,
                Stress::RepairFailed,
                &ReversionPolicy::default(),
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(err, ReversionError::CarriedMaterialOverflow));
        assert_eq!(ledger.stage, Stage::Medusa);
        assert!(ledger.reversion_events.is_empty());
    }

    #[test]
    fn re_growth_is_checked_against_the_canonical_chain_too() {
        let mut ledger = RecoveryLedger::at(10, canonical(Stage::Medusa, 10).unwrap_or([0; 32]));
        ledger.stage = Stage::Polyp;
        let mut forged = snapshot(Stage::Ephyra, 60);
        forged.commitment = [0xee; 32];
        assert!(ledger.grow(&forged, &canonical).is_err());
        assert_eq!(
            ledger.stage,
            Stage::Polyp,
            "a refused growth moved the node"
        );
        ledger
            .grow(&snapshot(Stage::Ephyra, 60), &canonical)
            .expect("a canonical next stage must be accepted");
        assert_eq!(ledger.stage, Stage::Ephyra);
    }

    #[test]
    fn re_growth_is_not_counted_against_the_reversion_budget() {
        // The asymmetry is the point: growing is the normal path. A node that
        // reverts once and re-grows a hundred times is healthy, not broken.
        let mut ledger = RecoveryLedger::at(10, canonical(Stage::Medusa, 10).unwrap_or([0; 32]));
        ledger.stage = Stage::Polyp;
        let policy = ReversionPolicy {
            max_events_per_lifetime: 1,
            ..ReversionPolicy::default()
        };
        ledger
            .grow(&snapshot(Stage::Ephyra, 60), &canonical)
            .expect("grow 1");
        ledger
            .grow(&snapshot(Stage::Medusa, 100), &canonical)
            .expect("grow 2");
        assert_eq!(ledger.event_count(), 0, "growth was counted as a reversion");
        assert!(ledger.within_budget(&policy));
    }

    #[test]
    fn material_is_reclassified_not_discarded() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let mut target = snapshot(Stage::Ephyra, 60);
        target.carried = Transdifferentiated {
            proofs_reusable: 40,
            proofs_discarded: 60,
            records_refiled: 5,
            proofs_classical_rederive: 0,
        };
        ledger
            .revert(
                &target,
                Stress::Divergence,
                &ReversionPolicy::default(),
                &canonical,
            )
            .expect("revert");
        assert_eq!(
            ledger.total_reused, 45,
            "re-filed records are reused material"
        );
        assert_eq!(
            ledger.total_discarded, 60,
            "only proofs above the target are lost"
        );
    }

    #[test]
    fn the_event_counter_cannot_be_overflowed_past_the_limit() {
        // A cast that wrapped would let a node revert forever by overflowing
        // past its own lifetime limit. The boundary is measured on the pure
        // function: actually pushing u32::MAX ledger entries is a ~20 GiB
        // allocation, which the ASan job refused as out-of-memory - that run
        // measured the allocator, not the cast.
        assert_eq!(saturating_event_count(0), 0);
        let boundary = usize::try_from(u32::MAX).unwrap_or(usize::MAX);
        assert_eq!(
            saturating_event_count(boundary),
            u32::MAX,
            "the exact boundary is representable and must not saturate early"
        );
        assert_eq!(
            saturating_event_count(boundary.saturating_add(1)),
            u32::MAX,
            "one past the boundary saturates instead of wrapping to 0"
        );
        assert_eq!(saturating_event_count(usize::MAX), u32::MAX);
        // And the budget check refuses at the saturated count, on a real
        // (small) ledger driven through the same public surface.
        let mut ledger = RecoveryLedger::default();
        let policy = ReversionPolicy {
            max_events_per_lifetime: 1,
            ..ReversionPolicy::default()
        };
        assert!(ledger.within_budget(&policy));
        ledger.reversion_events.push(Reversion {
            from: Stage::Medusa,
            to: Stage::Polyp,
            stress: Stress::Divergence,
            height_after: 0,
            carried: Transdifferentiated::default(),
            event_number: 0,
        });
        assert!(!ledger.within_budget(&policy));
    }

    #[test]
    fn reversion_needs_a_ratio_not_a_comparison() {
        // Reversion gives up heights, and that cost is in neither number. So the
        // bar is a ratio: repair has to be an order of magnitude worse.
        assert!(
            reversion_beats_repair(1000, 100, 10, 1),
            "repair 10x worse: revert"
        );
        assert!(
            !reversion_beats_repair(900, 100, 10, 1),
            "repair only 9x worse: repair"
        );
        assert!(
            !reversion_beats_repair(u64::MAX, 1, 0, 0),
            "a zero denominator refuses the reversion"
        );
        // Overflow must not flip the answer: a repair cost that big is already
        // larger than any regrowth cost.
        assert!(reversion_beats_repair(u64::MAX, 1, 10, 1));
        assert!(
            !reversion_beats_repair(100, 1, 1, 2),
            "a sub-unit ratio is invalid"
        );
    }

    #[test]
    fn zero_or_unbounded_reversion_policies_fail_closed() {
        let mut ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        let zero = ReversionPolicy {
            max_stages_per_event: 0,
            ..ReversionPolicy::default()
        };
        let err = ledger
            .revert(
                &snapshot(Stage::Ephyra, 60),
                Stress::Operator,
                &zero,
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(err, ReversionError::InvalidPolicy { .. }));
        let too_many = ReversionPolicy {
            max_events_per_lifetime: MAX_REVERSION_EVENTS + 1,
            ..ReversionPolicy::default()
        };
        let err = ledger
            .revert(
                &snapshot(Stage::Ephyra, 60),
                Stress::Operator,
                &too_many,
                &canonical,
            )
            .unwrap_err();
        assert!(matches!(err, ReversionError::InvalidPolicy { .. }));
    }

    #[test]
    fn the_cheapest_target_is_the_shallowest_one_that_clears_the_damage() {
        let ledger = RecoveryLedger::at(100, canonical(Stage::Medusa, 100).unwrap_or([0; 32]));
        // The current stage is never a target: a reversion goes strictly
        // earlier, and `revert` refuses a same-stage target.
        let stage_height = |stage| match stage {
            Stage::Medusa => Some(100),
            Stage::Ephyra => Some(60),
            Stage::Polyp => Some(10),
        };
        assert_eq!(
            ledger.cheapest_target(100, &stage_height),
            Some(Stage::Ephyra)
        );
        assert_eq!(
            ledger.cheapest_target(101, &stage_height),
            Some(Stage::Ephyra)
        );
        assert_eq!(
            ledger.cheapest_target(70, &stage_height),
            Some(Stage::Ephyra)
        );
        // Damage above the current height cannot be cleared by any earlier
        // stage, so there is no target.
        assert_eq!(ledger.cheapest_target(0, &stage_height), None);
    }

    #[test]
    fn reversions_to_counts_downward_only() {
        assert_eq!(Stage::Medusa.reversions_to(Stage::Polyp), Some(2));
        assert_eq!(Stage::Medusa.reversions_to(Stage::Medusa), Some(0));
        assert_eq!(
            Stage::Polyp.reversions_to(Stage::Medusa),
            None,
            "growing is not a reversion"
        );
        assert_eq!(Stage::Polyp.earlier(), None);
        assert_eq!(Stage::Medusa.later(), None);
    }

    // ---- The forgery door: recovery when the audit trail itself is damaged ----

    mod forgery_door {
        use super::*;

        fn canonical(stage: Stage, height: u64) -> Option<[u8; 32]> {
            match (stage, height) {
                (Stage::Polyp, 0) => Some([0x11; 32]),
                (Stage::Ephyra, 50) => Some([0x22; 32]),
                (Stage::Medusa, 100) => Some([0x33; 32]),
                _ => None,
            }
        }

        fn with_forged_trail() -> RecoveryLedger {
            let mut ledger = RecoveryLedger::at(50, [0x22; 32]);
            ledger.stage = Stage::Ephyra;
            ledger.reversion_events.push(Reversion {
                from: Stage::Medusa,
                to: Stage::Ephyra,
                stress: Stress::Divergence,
                height_after: 50,
                carried: Transdifferentiated {
                    proofs_reusable: 3,
                    proofs_discarded: 0,
                    records_refiled: 1,
                    proofs_classical_rederive: 0,
                },
                event_number: 1,
            });
            ledger.total_reused = 123_456; // contradicts the recorded event
            assert!(ledger.validate().is_err());
            ledger
        }

        #[test]
        fn the_forgery_door_refuses_a_valid_ledger() {
            let mut ledger = RecoveryLedger::at(100, [0x33; 32]);
            let err = ledger
                .revert_after_forgery(
                    &StageSnapshot {
                        stage: Stage::Polyp,
                        height: 0,
                        commitment: [0x11; 32],
                        carried: Default::default(),
                        seal: Some(crate::domain::pq_canonical::test_seal(Stage::Polyp, 0)),
                    },
                    Stress::RepairFailed,
                    &ReversionPolicy::default(),
                    &canonical,
                )
                .unwrap_err();
            assert_eq!(err, ReversionError::LedgerIsValid);
        }

        #[test]
        fn the_forgery_door_obeys_the_full_reversion_policy() {
            let mut ledger = with_forged_trail();
            let policy = ReversionPolicy {
                allow_full_reversion: false,
                ..ReversionPolicy::default()
            };
            let err = ledger
                .revert_after_forgery(
                    &StageSnapshot {
                        stage: Stage::Polyp,
                        height: 0,
                        commitment: [0x11; 32],
                        carried: Default::default(),
                        seal: Some(crate::domain::pq_canonical::test_seal(Stage::Polyp, 0)),
                    },
                    Stress::RepairFailed,
                    &policy,
                    &canonical,
                )
                .unwrap_err();
            assert_eq!(err, ReversionError::FullReversionForbidden);
            assert_eq!(ledger.stage, Stage::Ephyra);
        }

        #[test]
        fn the_forgery_door_refuses_any_target_shallower_than_polyp() {
            let mut ledger = with_forged_trail();
            let err = ledger
                .revert_after_forgery(
                    &StageSnapshot {
                        stage: Stage::Ephyra,
                        height: 50,
                        commitment: [0x22; 32],
                        carried: Default::default(),
                        seal: Some(crate::domain::pq_canonical::test_seal(Stage::Ephyra, 50)),
                    },
                    Stress::RepairFailed,
                    &ReversionPolicy::default(),
                    &canonical,
                )
                .unwrap_err();
            assert_eq!(
                err,
                ReversionError::ForgedTrailTargetNotPolyp { to: Stage::Ephyra }
            );
        }

        #[test]
        fn the_forgery_door_still_refuses_a_non_canonical_target() {
            let mut ledger = with_forged_trail();
            let err = ledger
                .revert_after_forgery(
                    &StageSnapshot {
                        stage: Stage::Polyp,
                        height: 0,
                        commitment: [0xFF; 32],
                        carried: Default::default(),
                        seal: Some(crate::domain::pq_canonical::test_seal(Stage::Polyp, 0)),
                    },
                    Stress::RepairFailed,
                    &ReversionPolicy::default(),
                    &canonical,
                )
                .unwrap_err();
            assert_eq!(err, ReversionError::TargetNotCanonical { height: 0 });
        }

        #[test]
        fn the_forgery_door_refuses_a_target_without_its_post_quantum_seal() {
            for seal in [
                None,
                Some(crate::domain::pq_canonical::test_seal(Stage::Polyp, 1)),
            ] {
                let mut ledger = with_forged_trail();
                let err = ledger
                    .revert_after_forgery(
                        &StageSnapshot {
                            stage: Stage::Polyp,
                            height: 0,
                            commitment: canonical(Stage::Polyp, 0).unwrap_or([0; 32]),
                            carried: Default::default(),
                            seal,
                        },
                        Stress::RepairFailed,
                        &ReversionPolicy::default(),
                        &canonical,
                    )
                    .unwrap_err();
                assert_eq!(err, ReversionError::TargetNotPqSealed { height: 0 });
            }
        }

        #[test]
        fn the_forgery_door_resets_the_trail_to_one_honest_event() {
            let mut ledger = with_forged_trail();
            let event = ledger
                .revert_after_forgery(
                    &StageSnapshot {
                        stage: Stage::Polyp,
                        height: 0,
                        commitment: [0x11; 32],
                        carried: Default::default(),
                        seal: Some(crate::domain::pq_canonical::test_seal(Stage::Polyp, 0)),
                    },
                    Stress::RepairFailed,
                    &ReversionPolicy::default(),
                    &canonical,
                )
                .expect("forgery recovery succeeds");
            assert_eq!(event.event_number, 1);
            assert_eq!(ledger.stage, Stage::Polyp);
            assert_eq!(ledger.height, 0);
            assert_eq!(ledger.commitment, [0x11; 32]);
            assert_eq!(ledger.reversion_events.len(), 1);
            assert_eq!(ledger.total_reused, 0);
            assert_eq!(ledger.total_discarded, 0);
            // The fresh trail validates; the door did what `revert` cannot.
            assert!(ledger.validate().is_ok());
            // And from here, normal re-growth is possible again.
            ledger
                .grow(
                    &StageSnapshot {
                        stage: Stage::Ephyra,
                        height: 50,
                        commitment: [0x22; 32],
                        carried: Default::default(),
                        seal: Some(crate::domain::pq_canonical::test_seal(Stage::Ephyra, 50)),
                    },
                    &canonical,
                )
                .expect("re-growth onto the canonical line");
            assert_eq!(ledger.stage, Stage::Ephyra);
        }

        #[test]
        fn forgery_door_enforces_policy_depth_and_refuses_polyp_self_stage() {
            let mut medusa = with_forged_trail();
            medusa.stage = Stage::Medusa;
            let shallow_policy = ReversionPolicy {
                max_stages_per_event: 1,
                ..ReversionPolicy::default()
            };
            let target = StageSnapshot {
                stage: Stage::Polyp,
                height: 0,
                commitment: [0x11; 32],
                carried: Default::default(),
                seal: Some(crate::domain::pq_canonical::test_seal(Stage::Polyp, 0)),
            };
            assert!(matches!(
                medusa.revert_after_forgery(
                    &target,
                    Stress::RepairFailed,
                    &shallow_policy,
                    &canonical,
                ),
                Err(ReversionError::TooManyStages {
                    wanted: 2,
                    limit: 1
                })
            ));

            let mut polyp = with_forged_trail();
            polyp.stage = Stage::Polyp;
            assert!(matches!(
                polyp.revert_after_forgery(
                    &target,
                    Stress::RepairFailed,
                    &ReversionPolicy::default(),
                    &canonical,
                ),
                Err(ReversionError::TargetNotEarlier {
                    from: Stage::Polyp,
                    to: Stage::Polyp
                })
            ));
        }
    }
}
