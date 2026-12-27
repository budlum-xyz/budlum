//! Atomic bundles: steps on several domains that all happen or none does.
//!
//! A bundle names its steps (a domain, who locks there and the digest of the
//! action it takes there) and a hub deadline. It runs in three phases, and no actor carries
//! anything between them:
//!
//! 1. **Prepare.** Each step locks on its own domain, and the locker the
//!    bundle names there emits an event whose payload is the step's lock
//!    digest ([`step_lock_digest`]). The same event from anyone else locks
//!    nothing and prepares nothing. Once the
//!    event is a live `Event` fact on the hub (carried by the domain's block
//!    producer, by the user, or pulled), `BundleTx::Prepare` records it
//!    against the step, before the deadline.
//! 2. **Decide.** Anyone may ask the hub to decide. When every step is
//!    prepared and the checkpoint that holds the last preparation is LDF
//!    final, the hub writes a `BundleDecision` fact that says committed.
//!    When the deadline has passed with a step missing, and a checkpoint at
//!    or past the deadline is LDF final, it writes one that says aborted.
//!    Before LDF finality there is no decision.
//! 3. **Settle.** Each domain reads the decision fact (through its echo of
//!    the hub, or a binding proof) and completes its step or releases its
//!    lock.
//!
//! One missing step rolls every step back; one decision binds every domain,
//! and it rests on two consensuses (the hub's LDF certificate).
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
use crate::settlement::registries::{Fact, FactId, FactKind, FACT_TTL_BLOCKS};

/// Steps one bundle may hold.
const MAX_BUNDLE_STEPS: usize = 16;
/// Undecided bundles one opener may hold at once.
const MAX_OPEN_PER_OPENER: usize = 64;

/// A bundle's 32-byte id.
pub type BundleId = [u8; 32];

/// One step: the domain it runs on, who locks it there and the digest of its
/// action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleStep {
    /// The domain.
    pub domain: DomainId,
    /// Who emits the lock event there: the contract that holds the lock.
    pub locker: Address,
    /// The digest of the action the step takes there.
    pub action_digest: [u8; 32],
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
            steps.extend_from_slice(step.locker.as_bytes());
            steps.extend_from_slice(&step.action_digest);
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
pub fn step_lock_digest(bundle: &BundleId, index: u32, step: &BundleStep) -> [u8; 32] {
    hash_fields_bytes(&[
        b"BDLM_BUNDLE_STEP_LOCK_V2",
        bundle,
        &index.to_le_bytes(),
        &step.domain.to_le_bytes(),
        step.locker.as_bytes(),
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
pub fn decision_value(bundle: &BundleId, outcome: Outcome) -> [u8; 32] {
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

    /// Drop the bundles decided more than a fact lifetime before `height`:
    /// their decision fact has expired.
    pub fn prune(&mut self, height: u64) {
        self.bundles.retain(|_, b| {
            b.decision
                .is_none_or(|(_, at)| height < at.saturating_add(FACT_TTL_BLOCKS))
        });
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

fn refused(msg: impl Into<String>) -> SettlementTxError {
    SettlementTxError::Refused(msg.into())
}

/// Whether a checkpoint at or past `height` holds a recorded LDF certificate.
fn ldf_final_from(state: &AccountState, height: u64) -> bool {
    state
        .settlement
        .ldf
        .certificates
        .range(height..)
        .next()
        .is_some()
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
            if spec.deadline <= height {
                return Err(refused("the deadline must lie ahead"));
            }
            for step in &spec.steps {
                if state.settlement.domains.get(step.domain).is_none() {
                    return Err(refused(format!("unknown domain {}", step.domain)));
                }
                if step.locker == Address::zero() {
                    return Err(refused("a step names who locks it"));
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
                || event.leaf_hash() != record.value_hash
                || event.emitter != spec_step.locker
                || event.payload_hash != step_lock_digest(bundle, *step, &spec_step)
            {
                return Err(refused(
                    "the fact is not the lock event of this step on its domain",
                ));
            }
            entry.prepared.insert(*step, (*fact, height));
            Ok(())
        }
        BundleTx::Decide { bundle } => {
            let entry = state
                .settlement
                .bundles
                .bundles
                .get(bundle)
                .ok_or_else(|| refused("unknown bundle"))?;
            if entry.decision.is_some() {
                return Err(refused("the bundle is decided"));
            }
            let all_prepared = entry.prepared.len() == entry.spec.steps.len();
            let outcome = if all_prepared {
                let last = entry
                    .prepared
                    .values()
                    .map(|(_, at)| *at)
                    .max()
                    .unwrap_or(0);
                if !ldf_final_from(state, last) {
                    return Err(refused(
                        "the checkpoint holding the last preparation is not LDF final yet",
                    ));
                }
                Outcome::Committed
            } else {
                if height <= entry.spec.deadline {
                    return Err(refused("steps are missing and the deadline has not passed"));
                }
                if !ldf_final_from(state, entry.spec.deadline) {
                    return Err(refused("no checkpoint past the deadline is LDF final yet"));
                }
                Outcome::Aborted
            };
            let fact = Fact {
                domain: HUB_DOMAIN,
                height,
                kind: FactKind::BundleDecision,
                subject: *bundle,
                value_hash: decision_value(bundle, outcome),
                finality_ref: hub_block_ref(height),
                guarantee: FinalityGuarantee::settlement_hub(),
            };
            state
                .settlement
                .facts
                .record(fact, ctx.sender, height, None)
                .map_err(|e| refused(e.to_string()))?;
            if let Some(entry) = state.settlement.bundles.bundles.get_mut(bundle) {
                entry.decision = Some((outcome, height));
            }
            Ok(())
        }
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
                "locker": hex32(&step.locker.0),
                "actionDigest": hex32(&step.action_digest),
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
                    locker: Address::from([0xE0; 32]),
                    action_digest: [1; 32],
                },
                BundleStep {
                    domain: 2,
                    locker: Address::from([0xE0; 32]),
                    action_digest: [2; 32],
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
}
