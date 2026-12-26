//! The duty planner: what a custodian node owes the chain at one block.
//!
//! [`plan`] is a pure function of the registry, the node's address, the
//! node's local share store, the epoch and the block height. It returns the
//! node's duties in the order they are done:
//!
//! 1. [`DutyTask::Prove`]: one `CustodyProofBatch` answering the open audits
//!    whose deadline is nearest, each proof built from the stored symbol
//!    ([`crate::bud::custody::prove_stored`]).
//! 2. [`DutyTask::Reclaim`]: a `ReclaimShare` for each object the node is
//!    lost in while it still keeps every share the challenges name.
//! 3. [`DutyTask::Ack`]: one `CustodyAckBatch` over the objects whose shares
//!    the node holds whole and has not acknowledged, first placements and
//!    renewals alike. A share with one symbol missing keeps its object out.
//! 4. [`DutyTask::Repair`]: the renewals this node rebuilds at this height,
//!    the segment closest to its fault ceiling first.
//!
//! Under custody rule 2 the same duties have shorter transactions: a
//! `CustodyAckEpoch` for everything an epoch placed on the node, sent once
//! it is whole or half the acknowledgment window passed, and again when more
//! arrived; `CustodyAnswers` in as many batches as the node may have pending;
//! and one `ReclaimHolder` for a node lost in every object.
//!
//! Every transaction a task builds is cut to fit the duty lane's share of
//! one block ([`crate::mempool::duty_lane::block_bytes`]), with room left
//! for the signature.

use super::super::custody::{prove_stored, Audit, CustodyProof};
use super::super::holdings::{LiveShare, Renewal};
use super::super::maintenance::{prioritize_shrink_repairs, SegmentRisk};
use super::super::placement::Class;
use super::super::registry::{Address, BudRegistry, ObjectKey, MAX_ACK_BATCH, MAX_ACK_EXCEPTIONS};
use super::super::repair::assign_repairer;
use super::super::symbol_protocol::VerifiedSymbolItem;
use super::super::tx::BudTx;
use crate::consensus::budget::MAX_TX_BYTES;
use crate::core::transaction::{
    custody_proofs_digest, Transaction, TransactionType, MAX_CUSTODY_PROOFS_PER_TX,
};
use crate::mempool::duty_lane;

/// One `(object, segment)` of a `CustodyAnswers` body.
const ANSWER_BYTES: u64 = 40;
/// What a signed answer batch takes beside its answers and proofs: an
/// ML-DSA-87 key and signature, or a policy witness of several, and the
/// fixed fields.
const SIGNED_BODY_BYTES: usize = 32 * 1024;

/// The most proofs one `CustodyProofBatch` carries.
const MAX_PROOFS_PER_BATCH: usize = 256;

/// What the node keeps locally: verified symbols of the shares it holds.
pub trait ShareStore {
    /// The stored, verified item of `esi`: the symbol and its sub-block 0
    /// proof with the path to the record's segments root.
    fn item(&self, object: &ObjectKey, segment: u64, esi: u32) -> Option<VerifiedSymbolItem>;

    /// Whether every symbol of `first_esi .. first_esi + count` is stored
    /// verified.
    fn holds_range(&self, object: &ObjectKey, segment: u64, first_esi: u32, count: u32) -> bool;
}

/// One duty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DutyTask {
    /// Answer open audits.
    Prove(Vec<(ObjectKey, CustodyProof)>),
    /// Answer open audits under rule 2: `(object, segment)` with its proof,
    /// strictly ascending. The proofs travel in the witness.
    Answer(Vec<((ObjectKey, u64), CustodyProof)>),
    /// Come back from being lost in every object.
    Return(Vec<CustodyProof>),
    /// Acknowledge what `epoch` placed on the node, but for `except`.
    AckEpoch {
        /// The epoch.
        epoch: u64,
        /// The objects the node does not have whole, strictly ascending.
        except: Vec<ObjectKey>,
        /// The objects it does.
        whole: usize,
    },
    /// Answer the reclaim challenges of an object the node is lost in.
    Reclaim {
        /// The object.
        object: ObjectKey,
        /// One proof per challenge, in challenge order.
        proofs: Vec<CustodyProof>,
    },
    /// Acknowledge every share of these objects, strictly ascending.
    Ack(Vec<ObjectKey>),
    /// Rebuild a renewal's share and send it to its new holder.
    Repair {
        /// The object.
        object: ObjectKey,
        /// The renewal to fill.
        renewal: Renewal,
    },
    /// Say what this node found when it opened a proposed re-encoding.
    Vote {
        /// The object that stands.
        old: ObjectKey,
        /// The shorter one it opened.
        new: ObjectKey,
        /// Whether the content came back.
        accept: bool,
    },
    /// A step of a board the node sits on: its keys, or tickets it signs.
    Board(Box<BudTx>),
}

impl DutyTask {
    /// The transaction this task sends; a repair sends symbols, not a
    /// transaction.
    #[must_use]
    pub fn transaction(&self) -> Option<BudTx> {
        match self {
            Self::Prove(proofs) => Some(BudTx::CustodyProofBatch {
                proofs: proofs.clone(),
            }),
            Self::Reclaim { object, proofs } => Some(BudTx::ReclaimShare {
                object: *object,
                proofs: proofs.clone(),
            }),
            Self::Ack(objects) => Some(BudTx::CustodyAckBatch {
                objects: objects.clone(),
            }),
            Self::Answer(answers) => Some(BudTx::CustodyAnswers {
                answers: answers.iter().map(|(at, _)| *at).collect(),
                proofs_digest: custody_proofs_digest(&self.proofs()),
            }),
            Self::Return(proofs) => Some(BudTx::ReclaimHolder {
                proofs_digest: custody_proofs_digest(proofs),
            }),
            Self::AckEpoch { epoch, except, .. } => Some(BudTx::CustodyAckEpoch {
                epoch: *epoch,
                except: except.clone(),
            }),
            Self::Vote { old, new, accept } => Some(BudTx::VoteReencode {
                old: *old,
                new: *new,
                accept: *accept,
            }),
            Self::Board(tx) => Some(tx.as_ref().clone()),
            Self::Repair { .. } => None,
        }
    }

    /// Its transaction with the witness it needs and what it settles.
    #[must_use]
    pub fn send(&self) -> Option<super::DutySend> {
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let (acks, answers) = match self {
            Self::Ack(objects) => (count(objects.len()), 0),
            Self::AckEpoch { whole, .. } => (count(*whole), 0),
            Self::Prove(proofs) => (0, count(proofs.len())),
            Self::Answer(answers) => (0, count(answers.len())),
            Self::Reclaim { proofs, .. } | Self::Return(proofs) => (0, count(proofs.len())),
            Self::Repair { .. } | Self::Vote { .. } | Self::Board(_) => (0, 0),
        };
        self.transaction().map(|tx| super::DutySend {
            tx,
            proofs: self.proofs(),
            acks,
            answers,
        })
    }

    /// The proofs its transaction carries in the witness.
    #[must_use]
    pub fn proofs(&self) -> Vec<CustodyProof> {
        match self {
            Self::Answer(answers) => answers.iter().map(|(_, proof)| proof.clone()).collect(),
            Self::Return(proofs) => proofs.clone(),
            _ => Vec::new(),
        }
    }
}

/// What the planner found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DutyPlan {
    /// The duties, in the order they are done.
    pub tasks: Vec<DutyTask>,
    /// Objects with an unacknowledged share the node does not hold whole:
    /// they wait for their symbols and are not acknowledged.
    pub withheld: usize,
    /// Open audits the node cannot answer from its store.
    pub unanswerable: usize,
}

/// Where the node stands at one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DutyAt {
    /// The node's account: the holder address the placement names.
    pub node: Address,
    /// The current epoch.
    pub epoch: u64,
    /// The block height.
    pub height: u64,
    /// Blocks per epoch on this chain.
    pub blocks_per_epoch: u64,
    /// The duty lane's share of one block, in bytes.
    pub lane_bytes: usize,
    /// Duty transactions the node may have pending at once
    /// ([`duty_lane::batches_per_window`]).
    pub batches: usize,
}

/// The bytes `tx` costs a block before it is signed.
fn unsigned_bytes(tx: &BudTx) -> usize {
    let template = Transaction::new_with_chain_id(
        crate::core::address::Address::zero(),
        crate::core::address::Address::zero(),
        0,
        0,
        u64::MAX,
        Vec::new(),
        u64::MAX,
        TransactionType::Bud(Box::new(tx.clone())),
    );
    duty_lane::block_bytes(&template)
}

/// Whether `tx` fits the lane's share with room for its signature.
fn fits(tx: &BudTx, lane_bytes: usize) -> bool {
    unsigned_bytes(tx).saturating_add(super::SIGNATURE_ROOM_BYTES) <= lane_bytes
}

/// The longest prefix of `items` whose transaction fits, by halving.
fn cut<T: Clone>(items: &[T], lane_bytes: usize, build: impl Fn(Vec<T>) -> BudTx) -> Vec<T> {
    let mut n = items.len();
    while n > 0 {
        let Some(prefix) = items.get(..n) else {
            return Vec::new();
        };
        if fits(&build(prefix.to_vec()), lane_bytes) {
            return prefix.to_vec();
        }
        n /= 2;
    }
    Vec::new()
}

/// The longest prefix of `answers` whose signed transaction fits the lane,
/// by halving; its binary size counts body and witness.
fn cut_answers(
    answers: &[((ObjectKey, u64), CustodyProof)],
    lane_bytes: usize,
) -> &[((ObjectKey, u64), CustodyProof)] {
    let mut n = answers.len().min(MAX_CUSTODY_PROOFS_PER_TX);
    while n > 0 {
        let Some(prefix) = answers.get(..n) else {
            return &[];
        };
        let bytes = prefix.iter().fold(0u64, |sum, (_, proof)| {
            sum.saturating_add(ANSWER_BYTES)
                .saturating_add(bincode::serialized_size(proof).unwrap_or(u64::MAX))
        });
        let size = usize::try_from(bytes).unwrap_or(usize::MAX);
        if size.saturating_add(SIGNED_BODY_BYTES) <= lane_bytes.min(MAX_TX_BYTES) {
            return prefix;
        }
        n /= 2;
    }
    &[]
}

/// The ESI an audit position names among `node`'s shares of its segment.
fn audited_esi(
    registry: &BudRegistry,
    object: &ObjectKey,
    node: &Address,
    audit: &Audit,
) -> Option<u32> {
    let view = registry.object_view(object)?;
    view.live_shares(audit.segment)
        .iter()
        .filter(|s| s.share.validator == *node)
        .find_map(|s| {
            let r = view.share_ref(s)?;
            let offset = audit.position.checked_sub(r.first_position)?;
            (offset < r.symbols)
                .then(|| u32::try_from(offset).ok())
                .flatten()
                .and_then(|o| s.share.first_esi.checked_add(o))
        })
}

/// The proof answering `audit` from the store, when the symbol is there.
fn answer(
    registry: &BudRegistry,
    store: &dyn ShareStore,
    object: &ObjectKey,
    node: &Address,
    audit: &Audit,
) -> Option<CustodyProof> {
    let esi = audited_esi(registry, object, node, audit)?;
    let item = store.item(object, audit.segment, esi)?;
    let proof = prove_stored(&item.symbol.data, &item.proof, audit.sub_block)?;
    let view = registry.object_view(object)?;
    view.verify(audit, &proof).then_some(proof)
}

/// Whether the store holds every share `node` has in `object`.
fn holds_whole(store: &dyn ShareStore, object: &ObjectKey, shares: &[LiveShare]) -> bool {
    !shares.is_empty()
        && shares
            .iter()
            .all(|s| store.holds_range(object, s.segment, s.share.first_esi, s.share.symbols))
}

/// [`repairer_for`], for the tests that follow a repair across blocks.
#[cfg(test)]
#[must_use]
pub fn repairer_at(
    registry: &BudRegistry,
    object: &ObjectKey,
    renewal: &Renewal,
    at: &DutyAt,
) -> Option<Address> {
    repairer_for(registry, object, renewal, at)
}

/// The repairer of `renewal` at `at.height`: the chain names the first, and
/// the duty moves on every [`super::super::repair::REPAIR_HANDOVER_BLOCKS`]
/// blocks through the same rendezvous order.
#[must_use]
fn repairer_for(
    registry: &BudRegistry,
    object: &ObjectKey,
    renewal: &Renewal,
    at: &DutyAt,
) -> Option<Address> {
    let obj = registry.object(object)?;
    let view = registry.object_view(object)?;
    let candidates: Vec<Address> = view
        .live_shares(renewal.segment)
        .iter()
        .filter(|s| {
            s.acked
                && s.share.class == Class::Full
                && s.share.validator != renewal.replaces
                && obj.custody.flag(&s.share.validator).is_none()
                && !view.lost(&s.share.validator)
        })
        .map(|s| s.share.validator)
        .collect();
    // A segment nobody has any more comes back through its outer group, once
    // for all its shares: the holders of the group's first parity row take
    // turns.
    let candidates = if candidates.is_empty() {
        super::group::repairers(registry, object, renewal.segment)
    } else {
        candidates
    };
    let assigned_height = renewal
        .assigned_epoch
        .saturating_mul(at.blocks_per_epoch.max(1));
    let mut elapsed = at.height.saturating_sub(assigned_height);
    // A holder leaving in good order hands its symbols over itself; the
    // others take turns only once it had its own.
    if renewal.same_symbols && renewal.repairer == renewal.replaces {
        if elapsed < super::super::repair::REPAIR_HANDOVER_BLOCKS
            && obj.custody.serves(&renewal.replaces)
        {
            return Some(renewal.replaces);
        }
        elapsed = elapsed.saturating_sub(super::super::repair::REPAIR_HANDOVER_BLOCKS);
    }
    assign_repairer(object, renewal.segment, &candidates, elapsed)
}

/// The node's duties at one block. See the module documentation for the
/// order.
#[must_use]
pub fn plan(registry: &BudRegistry, store: &dyn ShareStore, at: &DutyAt) -> DutyPlan {
    let node = at.node;
    let mut out = DutyPlan::default();

    // 1. Audits, the nearest deadline first.
    let mut audits: Vec<(ObjectKey, Audit, u64)> = registry
        .open_audits_for(&node)
        .into_iter()
        .filter(|(_, _, deadline)| *deadline >= at.epoch)
        .collect();
    audits.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
    let (sampled, audits): (Vec<_>, Vec<_>) = audits.into_iter().partition(|(object, _, _)| {
        registry
            .object(object)
            .is_some_and(|o| o.custody.uneven.is_some())
    });
    let mut proofs = Vec::new();
    for (object, audit, _) in &audits {
        match answer(registry, store, object, &node, audit) {
            Some(proof) => proofs.push((*object, proof)),
            None => out.unanswerable = out.unanswerable.saturating_add(1),
        }
    }
    proofs.truncate(MAX_PROOFS_PER_BATCH);
    let proofs = cut(&proofs, at.lane_bytes, |proofs| BudTx::CustodyProofBatch {
        proofs,
    });
    if !proofs.is_empty() {
        out.tasks.push(DutyTask::Prove(proofs));
    }

    let mut answers = Vec::new();
    for (object, audit, _) in &sampled {
        match answer(registry, store, object, &node, audit) {
            Some(proof) => answers.push(((*object, audit.segment), proof)),
            None => out.unanswerable = out.unanswerable.saturating_add(1),
        }
    }
    // The nearest deadlines fill the first batch; inside one the chain wants
    // the answers in order.
    let mut rest = answers.as_slice();
    for _ in 0..at.batches.max(1) {
        let batch = cut_answers(rest, at.lane_bytes);
        rest = rest.get(batch.len()..).unwrap_or_default();
        if batch.is_empty() {
            break;
        }
        let mut batch = batch.to_vec();
        batch.sort_by_key(|(at, _)| *at);
        out.tasks.push(DutyTask::Answer(batch));
    }
    if registry.is_lost_everywhere(&node) {
        let challenges = registry.return_challenges(&node);
        let proofs: Option<Vec<CustodyProof>> = challenges
            .iter()
            .map(|(object, c)| answer(registry, store, object, &node, c))
            .collect();
        if let Some(proofs) = proofs.filter(|p| !p.is_empty() || registry.owes_nothing(&node)) {
            out.tasks.push(DutyTask::Return(proofs));
        }
    }

    // 2. Reclaims and 3. acknowledgments.
    let (lost, unacked) = registry.duty_objects(&node);
    for object in lost {
        let challenges = registry.reclaim_challenges(&object, &node);
        if challenges.is_empty() {
            continue;
        }
        let proofs: Option<Vec<CustodyProof>> = challenges
            .iter()
            .map(|c| answer(registry, store, &object, &node, c))
            .collect();
        if let Some(proofs) = proofs {
            let task = DutyTask::Reclaim { object, proofs };
            if task
                .transaction()
                .is_some_and(|tx| fits(&tx, at.lane_bytes))
            {
                out.tasks.push(task);
            }
        }
    }
    let mut whole = Vec::new();
    for object in unacked {
        if holds_whole(store, &object, &registry.holder_shares(&object, &node)) {
            whole.push(object);
        } else {
            out.withheld = out.withheld.saturating_add(1);
        }
    }
    whole.truncate(MAX_ACK_BATCH);
    let whole = cut(&whole, at.lane_bytes, |objects| BudTx::CustodyAckBatch {
        objects,
    });
    if !whole.is_empty() {
        out.tasks.push(DutyTask::Ack(whole));
    }

    let half = registry.params().ack_deadline_epochs().div_ceil(2);
    for (epoch, objects, said) in registry.epochs_to_ack(&node) {
        let mut except: Vec<ObjectKey> = objects
            .iter()
            .filter(|object| {
                let shares = registry.holder_shares(object, &node);
                !shares.is_empty() && !holds_whole(store, object, &shares)
            })
            .copied()
            .collect();
        out.withheld = out.withheld.saturating_add(except.len());
        except.truncate(MAX_ACK_EXCEPTIONS);
        let late = at.epoch.saturating_sub(epoch) >= half;
        let news = said.as_ref().is_none_or(|said| except.len() < said.len());
        if news && (except.is_empty() || late) {
            out.tasks.push(DutyTask::AckEpoch {
                epoch,
                whole: objects.len() - except.len(),
                except,
            });
        }
    }

    // 4. Repairs this node owes at this height, the segment with the
    // smallest fault margin first.
    let mut risks: std::collections::BTreeMap<(ObjectKey, u64), SegmentRisk> =
        std::collections::BTreeMap::new();
    let mut repairs = Vec::new();
    for (object, renewal) in registry.open_renewals() {
        if renewal.share.validator == node
            || repairer_for(registry, &object, &renewal, at) != Some(node)
        {
            continue;
        }
        let segment = renewal.segment;
        if let std::collections::btree_map::Entry::Vacant(slot) = risks.entry((object, segment)) {
            let holders = registry
                .object_view(&object)
                .map_or(0, |view| view.live_shares(segment).len());
            let renewing = registry.object(&object).map_or(0, |o| {
                o.custody
                    .renewals
                    .iter()
                    .filter(|r| r.segment == segment && !r.acked)
                    .count()
            });
            let faults = registry
                .object(&object)
                .and_then(|o| o.custody.uneven)
                .map_or_else(
                    || u64::try_from(holders.saturating_sub(1) / 3).unwrap_or(u64::MAX),
                    |u| u64::from(u.faults),
                );
            slot.insert(SegmentRisk {
                object,
                segment,
                max_lost_shares: faults,
                lost_shares: u64::try_from(renewing).unwrap_or(u64::MAX),
                leaned_on: registry.dependents(&object) > 0,
            });
        }
        repairs.push((object, renewal));
    }
    let ordered: Vec<SegmentRisk> = risks.into_values().collect();
    for risk in prioritize_shrink_repairs(&ordered) {
        for (object, renewal) in &repairs {
            if *object == risk.object && renewal.segment == risk.segment {
                out.tasks.push(DutyTask::Repair {
                    object: *object,
                    renewal: *renewal,
                });
            }
        }
    }
    out
}
