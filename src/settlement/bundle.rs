//! Atomic bundles: steps on several domains that all happen or none does.
//!
//! A bundle names its steps (a domain, the digest of the action it takes
//! there and the contract that locks for it) and a hub deadline. It runs in
//! three phases, and no actor carries anything between them:
//!
//! 1. **Prepare.** Each step locks on its own domain, and the contract it
//!    names emits an event whose payload is the step's lock digest
//!    (`step_lock_digest`). The same payload from anybody else says nothing
//!    about a lock. Once the event is a live `Event` fact on the hub (carried
//!    by the domain's block producer, by the user, or pulled),
//!    `BundleTx::Prepare` records it against the step, before the deadline.
//! 2. **Decide.** Anyone may ask the hub to decide. When every step is
//!    prepared, no step's domain is frozen, out of service or gone, and the
//!    checkpoint that holds the last preparation is LDF final, the hub writes a
//!    `BundleDecision` fact that says committed. When the deadline has passed
//!    without that, and a checkpoint at or past the deadline is LDF final, it
//!    writes one that says aborted. Before LDF finality there is no decision.
//!    Past the deadline the hub decides by itself at the end of a block, so
//!    no lock waits for somebody to ask.
//! 3. **Settle.** Each domain reads the decision fact (through its echo of
//!    the hub, or a binding proof) and completes its step or releases its
//!    lock.
//!
//! One missing step rolls every step back; one decision binds every domain,
//! and it rests on two consensuses (the hub's LDF certificate). A bundle is
//! decided once: its deadline lies within a fact lifetime of its opening, so
//! by the time the book forgets a decision its id cannot open again.
//!
//! WIRING: `SettlementTx::Bundle` runs [`execute_bundle_tx`], the settlement
//! registries hold the [`BundleBook`] in their root and prune it at block
//! end, and `bud_getBundle` reads [`bundle_json`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::consensus::universal_finality::co_finality::HUB_DOMAIN;
use crate::consensus::universal_finality::FinalityGuarantee;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::DomainEvent;
use crate::domain::types::DomainId;
use crate::settlement::content_facts::hub_block_ref;
use crate::settlement::domains::{SettlementTxContext, SettlementTxError};
use crate::settlement::registries::{
    Fact, FactId, FactKind, SettlementRegistries, FACT_TTL_BLOCKS,
};
use crate::tokenomics::pool_deposit::occupancy_floor;

/// Steps one bundle may hold.
const MAX_BUNDLE_STEPS: usize = 16;
/// Undecided bundles one opener may hold at once.
const MAX_OPEN_PER_OPENER: usize = 64;

/// Bundles the hub holds in all, open or decided. Every block walks the
/// book, a bundle stays in it for up to two fact lifetimes, and an address
/// costs nothing, so the limit of one opener bounds no table.
const MAX_BUNDLES: usize = 16_384;
/// The bundles the book takes before a new one has to lock a deposit
/// (`occupancy_floor`). It comes back once the book forgot the bundle.
const FREE_BUNDLES: usize = 1_024;

/// A bundle's 32-byte id.
pub type BundleId = [u8; 32];

/// One step: the domain it runs on, its action and who locks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleStep {
    /// The domain.
    pub domain: DomainId,
    /// The digest of the action the step takes there.
    pub action_digest: [u8; 32],
    /// The contract that holds the lock and emits the lock event. Every party
    /// of the bundle checks it before it locks: the id binds it.
    pub emitter: Address,
}

/// What a bundle is: its steps and its hub deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSpec {
    /// The steps, in order.
    pub steps: Vec<BundleStep>,
    /// The last hub height a preparation is taken at.
    pub deadline: u64,
}

impl BundleSpec {
    /// The bundle's id under `opener`.
    #[must_use]
    pub fn id(&self, opener: &Address) -> BundleId {
        let mut steps: Vec<u8> = Vec::with_capacity(self.steps.len() * 68);
        for step in &self.steps {
            steps.extend_from_slice(&step.domain.to_le_bytes());
            steps.extend_from_slice(&step.action_digest);
            steps.extend_from_slice(step.emitter.as_bytes());
        }
        hash_fields_bytes(&[
            b"BDLM_BUNDLE_ID_V2",
            opener.as_bytes(),
            &self.deadline.to_le_bytes(),
            &steps,
        ])
    }
}

/// The payload a step's lock event carries on its domain.
#[must_use]
pub(crate) fn step_lock_digest(bundle: &BundleId, index: u32, step: &BundleStep) -> [u8; 32] {
    hash_fields_bytes(&[
        b"BDLM_BUNDLE_STEP_LOCK_V1",
        bundle,
        &index.to_le_bytes(),
        &step.domain.to_le_bytes(),
        &step.action_digest,
    ])
}

/// The hub's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// Every step completes.
    Committed,
    /// Every step releases its lock.
    Aborted,
}

impl Outcome {
    const fn tag(self) -> u8 {
        match self {
            Self::Committed => 1,
            Self::Aborted => 2,
        }
    }
}

/// The value hash of a bundle's decision fact.
#[must_use]
pub(crate) fn decision_value(bundle: &BundleId, outcome: Outcome) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_BUNDLE_DECISION_V1", bundle, &[outcome.tag()]])
}

/// A bundle as the hub keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleState {
    /// Who opened it.
    pub opener: Address,
    /// Its steps and deadline.
    pub spec: BundleSpec,
    /// Each prepared step: the lock fact and the hub height it was taken at.
    pub prepared: BTreeMap<u32, (FactId, u64)>,
    /// The decision and the hub height it was written at.
    pub decision: Option<(Outcome, u64)>,
}

impl BundleState {
    fn row(&self, id: &BundleId) -> [u8; 32] {
        let mut prepared: Vec<u8> = Vec::new();
        for (index, (fact, height)) in &self.prepared {
            prepared.extend_from_slice(&index.to_le_bytes());
            prepared.extend_from_slice(fact);
            prepared.extend_from_slice(&height.to_le_bytes());
        }
        let decision: Vec<u8> = self.decision.map_or_else(
            || vec![0u8],
            |(outcome, height)| {
                let mut out = vec![outcome.tag()];
                out.extend_from_slice(&height.to_le_bytes());
                out
            },
        );
        hash_fields_bytes(&[
            b"BDLM_BUNDLE_ROW_V1",
            id,
            self.opener.as_bytes(),
            &self.spec.id(&self.opener),
            &prepared,
            &decision,
        ])
    }
}

/// Open and decided bundles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleBook {
    #[serde(with = "crate::core::map_keys")]
    bundles: BTreeMap<BundleId, BundleState>,
}

/// Whether the hub takes the word of `domain` now: it is registered and
/// active, and the outside chain it reads, if any, is in service.
fn vouches(settlement: &SettlementRegistries, domain: DomainId) -> bool {
    settlement
        .domains
        .get(domain)
        .is_some_and(crate::domain::types::ConsensusDomain::is_active)
        && !settlement.domain_frozen(domain)
}

impl BundleBook {
    /// Whether no bundle is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bundles.is_empty()
    }

    /// One bundle.
    #[must_use]
    pub fn get(&self, id: &BundleId) -> Option<&BundleState> {
        self.bundles.get(id)
    }

    /// Forget the locks shown on `domain` for the bundles still undecided.
    pub(crate) fn withdraw_locks_of(&mut self, domain: DomainId) {
        for bundle in self.bundles.values_mut().filter(|b| b.decision.is_none()) {
            let steps = &bundle.spec.steps;
            bundle.prepared.retain(|index, _| {
                usize::try_from(*index)
                    .ok()
                    .and_then(|index| steps.get(index))
                    .is_some_and(|step| step.domain != domain)
            });
        }
    }

    /// Whether `bundle` was decided more than a fact lifetime before `height`.
    fn expired(bundle: &BundleState, height: u64) -> bool {
        bundle
            .decision
            .is_some_and(|(_, at)| height >= at.saturating_add(FACT_TTL_BLOCKS))
    }

    /// Whether [`Self::prune`] at `height` finds anything.
    pub(crate) fn holds_expired(&self, height: u64) -> bool {
        self.bundles.values().any(|b| Self::expired(b, height))
    }

    /// Drop the bundles decided more than a fact lifetime before `height`:
    /// their decision fact has expired.
    pub fn prune(&mut self, height: u64) {
        self.bundles.retain(|_, b| !Self::expired(b, height));
    }

    /// The book's commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let rows: Vec<[u8; 32]> = self.bundles.iter().map(|(id, b)| b.row(id)).collect();
        let mut fields: Vec<&[u8]> = Vec::with_capacity(rows.len() + 1);
        fields.push(b"BDLM_BUNDLE_BOOK_V1");
        for row in &rows {
            fields.push(row);
        }
        hash_fields_bytes(&fields)
    }
}

/// A bundle write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BundleTx {
    /// Open a bundle; the sender is its opener.
    Open {
        /// The steps and deadline.
        spec: BundleSpec,
    },
    /// Record a step's lock: a live `Event` fact of the step's domain whose
    /// event carries the step's lock digest.
    Prepare {
        /// The bundle.
        bundle: BundleId,
        /// The step's index.
        step: u32,
        /// The lock event's fact.
        fact: FactId,
        /// The lock event (its leaf hash is the fact's value).
        event: Box<DomainEvent>,
    },
    /// Decide a bundle; anyone may ask.
    Decide {
        /// The bundle.
        bundle: BundleId,
    },
}

/// What the hub decides about `bundle` at `height`, or why not yet.
fn outcome(
    settlement: &SettlementRegistries,
    bundle: &BundleId,
    height: u64,
) -> Result<Outcome, SettlementTxError> {
    let entry = settlement
        .bundles
        .get(bundle)
        .ok_or_else(|| refused("unknown bundle"))?;
    if entry.decision.is_some() {
        return Err(refused("the bundle is decided"));
    }
    // A lock on a chain whose history is contradicted or disputed may never
    // have been taken, and a chain that is gone completes nothing.
    let mut touched = entry.spec.steps.iter().map(|step| step.domain);
    let broken = touched.find(|id| !vouches(settlement, *id));
    let deadline = entry.spec.deadline;
    if entry.prepared.len() == entry.spec.steps.len() && broken.is_none() {
        let last = entry.prepared.values().map(|(_, at)| *at).max();
        if !ldf_final_from(settlement, last.unwrap_or(0)) {
            return Err(refused(
                "the checkpoint holding the last preparation is not LDF final yet",
            ));
        }
        return Ok(Outcome::Committed);
    }
    if height <= deadline {
        return Err(refused(broken.map_or_else(
            || "steps are missing and the deadline has not passed".to_string(),
            |id| format!("domain {id} is not active and the deadline has not passed"),
        )));
    }
    if !ldf_final_from(settlement, deadline) {
        return Err(refused("no checkpoint past the deadline is LDF final yet"));
    }
    Ok(Outcome::Aborted)
}

/// Decide `bundle` and write its decision fact, proven by `prover`.
fn decide(
    settlement: &mut SettlementRegistries,
    bundle: &BundleId,
    prover: Address,
    height: u64,
) -> Result<(), SettlementTxError> {
    let outcome = outcome(settlement, bundle, height)?;
    let fact = Fact {
        domain: HUB_DOMAIN,
        height,
        kind: FactKind::BundleDecision,
        subject: *bundle,
        value_hash: decision_value(bundle, outcome),
        finality_ref: hub_block_ref(height),
        guarantee: FinalityGuarantee::settlement_hub(),
    };
    settlement
        .facts
        .record(fact, prover, height, None)
        .map_err(|e| refused(e.to_string()))?;
    if let Some(entry) = settlement.bundles.bundles.get_mut(bundle) {
        entry.decision = Some((outcome, height));
    }
    Ok(())
}

/// Decide at the end of block `height` every bundle whose deadline a final
/// checkpoint has passed. A step's lock is held on another chain until the
/// decision is there.
pub fn decide_overdue(settlement: &mut SettlementRegistries, height: u64) {
    let due: Vec<(BundleId, Address)> = settlement
        .bundles
        .bundles
        .iter()
        .filter(|(_, b)| b.decision.is_none() && b.spec.deadline < height)
        .map(|(id, b)| (*id, b.opener))
        .collect();
    for (bundle, opener) in due {
        if let Err(error) = decide(settlement, &bundle, opener, height) {
            tracing::debug!(bundle = %hex::encode(bundle), %error, "undecided bundle");
        }
    }
}

fn refused(msg: impl Into<String>) -> SettlementTxError {
    SettlementTxError::Refused(msg.into())
}

/// Whether a checkpoint at or past `height` holds a recorded LDF certificate.
fn ldf_final_from(settlement: &SettlementRegistries, height: u64) -> bool {
    settlement.ldf.certificates.range(height..).next().is_some()
}

/// Apply one bundle write.
///
/// # Errors
///
/// Why the write was refused; a refused write changes nothing.
pub fn execute_bundle_tx(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    tx: &BundleTx,
) -> Result<(), SettlementTxError> {
    let height = state.current_block_height;
    match tx {
        BundleTx::Open { spec } => {
            if spec.steps.is_empty() || spec.steps.len() > MAX_BUNDLE_STEPS {
                return Err(refused(format!(
                    "a bundle holds 1 to {MAX_BUNDLE_STEPS} steps"
                )));
            }
            if spec.deadline <= height || spec.deadline - height > FACT_TTL_BLOCKS {
                return Err(refused(format!(
                    "the deadline must lie 1 to {FACT_TTL_BLOCKS} blocks ahead"
                )));
            }
            for step in &spec.steps {
                if !vouches(&state.settlement, step.domain) {
                    return Err(refused(format!(
                        "domain {} is unknown or not active",
                        step.domain
                    )));
                }
                if step.emitter == Address::zero() {
                    return Err(refused("a step names the contract that locks for it"));
                }
            }
            let open = state
                .settlement
                .bundles
                .bundles
                .values()
                .filter(|b| b.opener == ctx.sender && b.decision.is_none())
                .count();
            if open >= MAX_OPEN_PER_OPENER {
                return Err(refused(format!(
                    "an opener holds at most {MAX_OPEN_PER_OPENER} undecided bundles"
                )));
            }
            let id = spec.id(&ctx.sender);
            if state.settlement.bundles.bundles.contains_key(&id) {
                return Err(refused("the bundle is open already"));
            }
            let rows = state.settlement.bundles.bundles.len();
            if rows >= MAX_BUNDLES {
                return Err(refused(format!(
                    "the hub holds at most {MAX_BUNDLES} bundles"
                )));
            }
            let deposit = occupancy_floor(rows, FREE_BUNDLES, MAX_BUNDLES);
            state
                .lock_crowded_row(
                    &AccountState::bundle_row(&id),
                    &ctx.sender,
                    ctx.fee,
                    deposit,
                )
                .map_err(refused)?;
            state.settlement.bundles.bundles.insert(
                id,
                BundleState {
                    opener: ctx.sender,
                    spec: spec.clone(),
                    prepared: BTreeMap::new(),
                    decision: None,
                },
            );
            Ok(())
        }
        BundleTx::Prepare {
            bundle,
            step,
            fact,
            event,
        } => {
            let record = state
                .settlement
                .usable_fact(fact, height)
                .map_err(|e| refused(e.to_string()))?
                .fact
                .clone();
            let entry = state
                .settlement
                .bundles
                .bundles
                .get_mut(bundle)
                .ok_or_else(|| refused("unknown bundle"))?;
            if entry.decision.is_some() {
                return Err(refused("the bundle is decided"));
            }
            if height > entry.spec.deadline {
                return Err(refused("the bundle's deadline has passed"));
            }
            let index = usize::try_from(*step).map_err(|_| refused("no such step"))?;
            let spec_step = *entry
                .spec
                .steps
                .get(index)
                .ok_or_else(|| refused("no such step"))?;
            if entry.prepared.contains_key(step) {
                return Err(refused("the step is prepared already"));
            }
            if record.kind != FactKind::Event
                || record.domain != spec_step.domain
                || event.domain_id != spec_step.domain
                || event.emitter != spec_step.emitter
                || event.leaf_hash() != record.value_hash
                || event.payload_hash != step_lock_digest(bundle, *step, &spec_step)
            {
                return Err(refused(
                    "the fact is not the lock event of this step on its domain",
                ));
            }
            entry.prepared.insert(*step, (*fact, height));
            Ok(())
        }
        BundleTx::Decide { bundle } => decide(&mut state.settlement, bundle, ctx.sender, height),
    }
}

/// The read view of one bundle (`bud_getBundle`).
#[must_use]
pub fn bundle_json(state: &AccountState, id: &BundleId) -> serde_json::Value {
    let hex32 = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    let Some(b) = state.settlement.bundles.get(id) else {
        return serde_json::json!({ "bundle": hex32(id), "state": null });
    };
    let steps: Vec<serde_json::Value> = b
        .spec
        .steps
        .iter()
        .enumerate()
        .map(|(i, step)| {
            let index = u32::try_from(i).unwrap_or(u32::MAX);
            let prepared = b.prepared.get(&index);
            serde_json::json!({
                "domain": step.domain,
                "actionDigest": hex32(&step.action_digest),
                "emitter": step.emitter.to_hex(),
                "lockDigest": hex32(&step_lock_digest(id, index, step)),
                "preparedFact": prepared.map(|(fact, _)| hex32(fact)),
                "preparedAt": prepared.map(|(_, at)| *at),
            })
        })
        .collect();
    let decision = b.decision.map(|(outcome, at)| {
        serde_json::json!({
            "outcome": match outcome {
                Outcome::Committed => "committed",
                Outcome::Aborted => "aborted",
            },
            "height": at,
            "value": hex32(&decision_value(id, outcome)),
        })
    });
    serde_json::json!({
        "bundle": hex32(id),
        "opener": b.opener.to_hex(),
        "deadline": b.spec.deadline,
        "steps": steps,
        "decision": decision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bundle_id_binds_opener_steps_and_deadline() {
        let spec = BundleSpec {
            steps: vec![
                BundleStep {
                    domain: 1,
                    action_digest: [1; 32],
                    emitter: Address::from([0xE0; 32]),
                },
                BundleStep {
                    domain: 2,
                    action_digest: [2; 32],
                    emitter: Address::from([0xE0; 32]),
                },
            ],
            deadline: 100,
        };
        let a = Address::from([1; 32]);
        let b = Address::from([2; 32]);
        assert_ne!(spec.id(&a), spec.id(&b));
        let later = BundleSpec {
            deadline: 101,
            ..spec.clone()
        };
        assert_ne!(spec.id(&a), later.id(&a));
        let id = spec.id(&a);
        assert_ne!(
            step_lock_digest(&id, 0, &spec.steps[0]),
            step_lock_digest(&id, 1, &spec.steps[0])
        );
        assert_ne!(
            decision_value(&id, Outcome::Committed),
            decision_value(&id, Outcome::Aborted)
        );
    }

    /// Opening a bundle locked nothing, and every block walks the book: free
    /// addresses could grow it without end.
    #[test]
    fn a_filling_book_asks_a_deposit_that_comes_back_when_it_forgets() {
        const CHAIN: u64 = 45_262;
        let alice = Address::from([1u8; 32]);
        let mut state = AccountState::new();
        state.current_block_height = 100;
        state.try_add_balance(&alice, 1_000_000_000).unwrap();
        let domain = crate::domain::default_domain(
            7,
            crate::domain::types::ConsensusKind::PoA,
            CHAIN,
            "poa-authority-quorum",
            1,
        );
        crate::settlement::domains::register_domain(&mut state, domain).unwrap();
        let fill = |state: &mut AccountState, rows: usize| {
            let book = &mut state.settlement.bundles.bundles;
            for n in book.len()..rows {
                let mut id = [0xAA; 32];
                id[..8].copy_from_slice(&(n as u64).to_be_bytes());
                let row = BundleState {
                    opener: Address::from(id),
                    spec: BundleSpec {
                        steps: Vec::new(),
                        deadline: 1_000,
                    },
                    prepared: BTreeMap::new(),
                    decision: Some((Outcome::Aborted, 100)),
                };
                book.insert(id, row);
            }
        };
        let open = |state: &mut AccountState, deadline: u64, fee: u64| {
            let spec = BundleSpec {
                steps: vec![BundleStep {
                    domain: 7,
                    action_digest: [1; 32],
                    emitter: Address::from([0xE0; 32]),
                }],
                deadline,
            };
            let ctx = SettlementTxContext {
                sender: alice,
                chain_id: CHAIN,
                fee,
                bls: crate::cross_domain::external::IntakeState::production_bls,
            };
            let id = spec.id(&alice);
            execute_bundle_tx(state, &ctx, &BundleTx::Open { spec })
                .map(|()| id)
                .map_err(|e| e.to_string())
        };
        let supply = state.total_bud_committed();
        fill(&mut state, FREE_BUNDLES - 1);
        open(&mut state, 200, 1).unwrap();
        assert_eq!(state.get_balance(&alice), 1_000_000_000);
        let deposit = occupancy_floor(FREE_BUNDLES, FREE_BUNDLES, MAX_BUNDLES);
        assert!(deposit > 0);
        // The deposit stands beside the fee, and a refusal opens nothing.
        let poor = open(&mut state, 201, 1_000_000_000 - deposit + 1).unwrap_err();
        assert!(poor.contains("crowded"), "{poor}");
        assert_eq!(state.settlement.bundles.bundles.len(), FREE_BUNDLES);
        let priced = open(&mut state, 201, 1).unwrap();
        assert_eq!(state.get_balance(&alice), 1_000_000_000 - deposit);
        assert_eq!(state.total_bud_committed(), supply);
        // A bundle the book still holds keeps its deposit.
        state.advance_epoch(0, CHAIN);
        assert_eq!(state.get_balance(&alice), 1_000_000_000 - deposit);
        fill(&mut state, MAX_BUNDLES);
        let full = open(&mut state, 202, 1).unwrap_err();
        assert!(full.contains("at most"), "{full}");
        state.settlement.bundles.bundles.remove(&priced);
        state.advance_epoch(0, CHAIN);
        assert_eq!(state.get_balance(&alice), 1_000_000_000);
        assert_eq!(state.total_bud_committed(), supply);
    }
}
