//! B.U.D. content facts and the mirrors that follow them.
//!
//! Two fact kinds come from the hub's own B.U.D. state, not from a domain's
//! commitment:
//!
//! * **`ContentRecord`**: what the chain holds for a commitment (its content
//!   id, owner, visibility class, the last paid epoch and whether its custody
//!   fully stands). It is produced on request: `ContentFactTx::Prove` records
//!   it in the Fact Ledger with the requester as its first prover, and every
//!   later user names its 32-byte id.
//! * **`Deletion`**: the chain writes it itself when an object leaves the
//!   registry (an owner deletion, an expiry or a takedown), at the end of the
//!   block that removed it. Its first prover is the chain (the zero address),
//!   so its usage fee is burned whole.
//!
//! A contract on another chain that shows B.U.D. content (an NFT that points
//! at `bud://<commitment>`, a wrapper, a mirror) registers itself here
//! ([`MirrorRegistry`]). When the object is deleted, every registered mirror
//! receives a notice that names the deletion fact; the mirror's contract
//! checks the fact through the hub verifier and burns or updates its own
//! record. Deletion becomes an event other chains can prove.
//!
//! A hub fact rests on the hub block at its height: that block's header
//! commits the settlement root, and with it the Fact Ledger, through the
//! Module Root Tree, and the LDF certificate of its checkpoint makes it
//! final. A light client that holds a finalized header reads the record
//! itself from `bud_root` instead ([`crate::bud::registry::BudObjectInclusion`]).
//!
//! WIRING: `SettlementTx::ContentFacts` runs [`execute_content_fact_tx`], the
//! block apply path runs [`record_deletions`] before the state root, and
//! `bud_getContentMirrors` reads [`mirrors_json`]; the record and mirror
//! types are what those doors store and hash.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::bud::content_id::ContentIdKind;
use crate::bud::registry::{ObjectEntry, ObjectKey, Tombstone, TombstoneKind};
use crate::consensus::universal_finality::co_finality::HUB_DOMAIN;
use crate::consensus::universal_finality::FinalityGuarantee;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::domain::types::DomainId;
use crate::settlement::domains::{SettlementTxContext, SettlementTxError};
use crate::settlement::registries::{Fact, FactId, FactKind, FACT_TTL_BLOCKS};

/// Mirrors one object may hold.
const MAX_MIRRORS_PER_OBJECT: usize = 16;

/// What an object's record shows about who opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VisibilityClass {
    /// Public content: anyone opens it.
    Public,
    /// Sealed content with an open sale listing.
    Listed,
    /// Sealed content: the owner and the holders of its grants open it.
    Sealed,
}

impl VisibilityClass {
    const fn tag(self) -> u8 {
        match self {
            Self::Public => 0,
            Self::Listed => 1,
            Self::Sealed => 2,
        }
    }
}

/// The value of a `ContentRecord` fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentRecord {
    /// The object commitment (the fact's subject).
    pub commitment: ObjectKey,
    /// The content id digest.
    pub content_id: [u8; 32],
    /// The owner.
    pub owner: [u8; 32],
    /// Who opens it.
    pub visibility: VisibilityClass,
    /// The last epoch the object is paid for.
    pub paid_through_epoch: u64,
    /// Whether its custody fully stands: placed, acknowledged, no holder
    /// lost, no renewal waiting.
    pub custody_healthy: bool,
}

impl ContentRecord {
    /// The record of a live object.
    #[must_use]
    pub fn of(commitment: &ObjectKey, entry: &ObjectEntry, listed: bool) -> Self {
        let visibility = match (entry.record.content_id.kind, listed) {
            (ContentIdKind::Public, _) => VisibilityClass::Public,
            (ContentIdKind::Sealed, true) => VisibilityClass::Listed,
            (ContentIdKind::Sealed, false) => VisibilityClass::Sealed,
        };
        Self {
            commitment: *commitment,
            content_id: entry.record.content_id.digest,
            owner: entry.owner,
            visibility,
            paid_through_epoch: entry.expires_at,
            custody_healthy: entry.custody_stands(),
        }
    }

    /// The fact's value hash.
    #[must_use]
    pub fn value_hash(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_CONTENT_RECORD_V1",
            &self.commitment,
            &self.content_id,
            &self.owner,
            &[self.visibility.tag()],
            &self.paid_through_epoch.to_le_bytes(),
            &[u8::from(self.custody_healthy)],
        ])
    }
}

/// The value of a `Deletion` fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionRecord {
    /// The deleted commitment (the fact's subject).
    pub commitment: ObjectKey,
    /// Why it was deleted.
    pub kind: TombstoneKind,
    /// The epoch it was deleted in.
    pub epoch: u64,
}

impl DeletionRecord {
    /// The fact's value hash.
    #[must_use]
    pub fn value_hash(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_DELETION_RECORD_V1",
            &self.commitment,
            self.kind.as_str().as_bytes(),
            &self.epoch.to_le_bytes(),
        ])
    }
}

/// The finality reference of a hub fact recorded at `height`: the hub block
/// at that height.
#[must_use]
pub fn hub_block_ref(height: u64) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_HUB_BLOCK_REF_V1", &height.to_le_bytes()])
}

fn hub_fact(kind: FactKind, subject: ObjectKey, value_hash: [u8; 32], height: u64) -> Fact {
    Fact {
        domain: HUB_DOMAIN,
        height,
        kind,
        subject,
        value_hash,
        finality_ref: hub_block_ref(height),
        guarantee: FinalityGuarantee::settlement_hub(),
    }
}

/// The `ContentRecord` fact of a live object at `height`.
#[must_use]
pub fn content_record_fact(record: &ContentRecord, height: u64) -> Fact {
    hub_fact(
        FactKind::ContentRecord,
        record.commitment,
        record.value_hash(),
        height,
    )
}

/// The `Deletion` fact of a deleted object at `height`.
#[must_use]
pub fn deletion_fact(record: &DeletionRecord, height: u64) -> Fact {
    hub_fact(
        FactKind::Deletion,
        record.commitment,
        record.value_hash(),
        height,
    )
}

/// A contract on another chain that shows an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Mirror {
    /// The chain the mirror lives on (a registered domain).
    pub domain: DomainId,
    /// The contract, left-padded to 32 bytes.
    pub contract: [u8; 32],
    /// The token or record id inside the contract.
    pub token: [u8; 32],
}

/// A deletion notice for one mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorNotice {
    /// The mirror to update.
    pub mirror: Mirror,
    /// The deleted commitment.
    pub commitment: ObjectKey,
    /// The deletion fact the mirror verifies.
    pub deletion_fact: FactId,
    /// The hub height the notice was written at.
    pub height: u64,
}

impl MirrorNotice {
    fn row(&self, id: u64) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_MIRROR_NOTICE_V1",
            &id.to_le_bytes(),
            &self.mirror.domain.to_le_bytes(),
            &self.mirror.contract,
            &self.mirror.token,
            &self.commitment,
            &self.deletion_fact,
            &self.height.to_le_bytes(),
        ])
    }
}

/// The mirrors of each object, and the deletion notices waiting for them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorRegistry {
    #[serde(with = "crate::core::map_keys")]
    mirrors: BTreeMap<ObjectKey, BTreeSet<Mirror>>,
    notices: BTreeMap<u64, MirrorNotice>,
    next_notice: u64,
}

/// Why a mirror write was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MirrorError {
    /// The object holds its most mirrors already.
    #[error("an object holds at most {MAX_MIRRORS_PER_OBJECT} mirrors")]
    Full,
    /// The mirror is registered already.
    #[error("the mirror is registered already")]
    Duplicate,
    /// The mirror is not registered.
    #[error("the mirror is not registered")]
    Unknown,
}

impl MirrorRegistry {
    /// Whether no mirror and no notice is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mirrors.is_empty() && self.notices.is_empty()
    }

    /// The mirrors of `object`.
    #[must_use]
    pub fn mirrors_of(&self, object: &ObjectKey) -> Vec<Mirror> {
        self.mirrors
            .get(object)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The notices waiting for mirrors on `domain`, oldest first, with their
    /// ids.
    #[must_use]
    pub fn notices_for(&self, domain: DomainId) -> Vec<(u64, MirrorNotice)> {
        self.notices
            .iter()
            .filter(|(_, n)| n.mirror.domain == domain)
            .map(|(id, n)| (*id, *n))
            .collect()
    }

    /// Register `mirror` for `object`.
    ///
    /// # Errors
    ///
    /// [`MirrorError::Full`] or [`MirrorError::Duplicate`].
    pub fn register(&mut self, object: ObjectKey, mirror: Mirror) -> Result<(), MirrorError> {
        let set = self.mirrors.entry(object).or_default();
        if set.contains(&mirror) {
            return Err(MirrorError::Duplicate);
        }
        if set.len() >= MAX_MIRRORS_PER_OBJECT {
            return Err(MirrorError::Full);
        }
        set.insert(mirror);
        Ok(())
    }

    /// Drop `mirror` from `object`.
    ///
    /// # Errors
    ///
    /// [`MirrorError::Unknown`].
    pub fn unregister(&mut self, object: &ObjectKey, mirror: &Mirror) -> Result<(), MirrorError> {
        let set = self.mirrors.get_mut(object).ok_or(MirrorError::Unknown)?;
        if !set.remove(mirror) {
            return Err(MirrorError::Unknown);
        }
        if set.is_empty() {
            self.mirrors.remove(object);
        }
        Ok(())
    }

    /// `object` was deleted: write one notice per registered mirror and
    /// forget the mirrors. Returns how many notices were written.
    pub fn on_deletion(&mut self, object: &ObjectKey, deletion_fact: FactId, height: u64) -> usize {
        let Some(set) = self.mirrors.remove(object) else {
            return 0;
        };
        let count = set.len();
        for mirror in set {
            let id = self.next_notice;
            self.next_notice = self.next_notice.saturating_add(1);
            self.notices.insert(
                id,
                MirrorNotice {
                    mirror,
                    commitment: *object,
                    deletion_fact,
                    height,
                },
            );
        }
        count
    }

    /// Drop the notices older than the fact lifetime at `height`: their
    /// deletion fact has expired, and its archive proves it again.
    pub fn expire(&mut self, height: u64) {
        self.notices
            .retain(|_, n| height < n.height.saturating_add(FACT_TTL_BLOCKS));
    }

    /// The registry's commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut rows: Vec<[u8; 32]> = Vec::new();
        for (object, set) in &self.mirrors {
            for m in set {
                rows.push(hash_fields_bytes(&[
                    b"BDLM_MIRROR_V1",
                    object,
                    &m.domain.to_le_bytes(),
                    &m.contract,
                    &m.token,
                ]));
            }
        }
        for (id, n) in &self.notices {
            rows.push(n.row(*id));
        }
        let next = self.next_notice.to_le_bytes();
        let mut fields: Vec<&[u8]> = Vec::with_capacity(rows.len() + 2);
        fields.push(b"BDLM_MIRROR_REGISTRY_V1");
        fields.push(&next);
        for row in &rows {
            fields.push(row);
        }
        hash_fields_bytes(&fields)
    }
}

/// A content fact or mirror write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContentFactTx {
    /// Record the `ContentRecord` fact of a live object; the sender is its
    /// first prover.
    Prove {
        /// The object.
        object: ObjectKey,
    },
    /// Register a mirror of an object the sender owns.
    RegisterMirror {
        /// The object.
        object: ObjectKey,
        /// The mirror.
        mirror: Mirror,
    },
    /// Drop a mirror of an object the sender owns.
    DropMirror {
        /// The object.
        object: ObjectKey,
        /// The mirror.
        mirror: Mirror,
    },
}

fn refused(msg: impl Into<String>) -> SettlementTxError {
    SettlementTxError::Refused(msg.into())
}

fn owned_object<'a>(
    state: &'a AccountState,
    object: &ObjectKey,
    sender: &Address,
) -> Result<&'a ObjectEntry, SettlementTxError> {
    let entry = state
        .bud
        .object(object)
        .ok_or_else(|| refused(format!("{} is not a live object", hex::encode(object))))?;
    if entry.owner != sender.0 {
        return Err(refused("only the object's owner names its mirrors"));
    }
    Ok(entry)
}

/// Apply one content fact or mirror write.
///
/// # Errors
///
/// Why the write was refused; a refused write changes nothing.
pub fn execute_content_fact_tx(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    tx: &ContentFactTx,
) -> Result<(), SettlementTxError> {
    let height = state.current_block_height;
    match tx {
        ContentFactTx::Prove { object } => {
            let entry = state
                .bud
                .object(object)
                .ok_or_else(|| refused(format!("{} is not a live object", hex::encode(object))))?;
            let listed = state.bud.sales().listing_of(object).is_some();
            let record = ContentRecord::of(object, entry, listed);
            state
                .settlement
                .facts
                .record(
                    content_record_fact(&record, height),
                    ctx.sender,
                    height,
                    None,
                )
                .map_err(|e| refused(e.to_string()))?;
            Ok(())
        }
        ContentFactTx::RegisterMirror { object, mirror } => {
            owned_object(state, object, &ctx.sender)?;
            if state.settlement.domains.get(mirror.domain).is_none() {
                return Err(refused(format!("unknown domain {}", mirror.domain)));
            }
            state
                .settlement
                .mirrors
                .register(*object, *mirror)
                .map_err(|e| refused(e.to_string()))
        }
        ContentFactTx::DropMirror { object, mirror } => {
            owned_object(state, object, &ctx.sender)?;
            state
                .settlement
                .mirrors
                .unregister(object, mirror)
                .map_err(|e| refused(e.to_string()))
        }
    }
}

/// The block-end step: turn every object the block removed into a
/// `Deletion` fact, and notify the object's mirrors. Every path that applies
/// a block runs it before the state root, after the last B.U.D. change.
pub fn record_deletions(state: &mut AccountState, height: u64) {
    let deleted: Vec<(ObjectKey, Tombstone)> = state.bud.take_deletions();
    for (commitment, tombstone) in deleted {
        let record = DeletionRecord {
            commitment,
            kind: tombstone.kind,
            epoch: tombstone.epoch,
        };
        let fact = deletion_fact(&record, height);
        let id = fact.id();
        // The same commitment deleted twice in one block (a re-upload in
        // between) keeps the first fact: the second has another value under
        // the same id, and the first already notified the mirrors.
        if state
            .settlement
            .facts
            .record(fact, Address::zero(), height, None)
            .is_ok()
        {
            state
                .settlement
                .mirrors
                .on_deletion(&commitment, id, height);
        }
    }
    state.settlement.mirrors.expire(height);
}

/// The read view of the mirrors and notices of `object`
/// (`bud_contentMirrors`).
#[must_use]
pub fn mirrors_json(state: &AccountState, object: &ObjectKey) -> serde_json::Value {
    let hex32 = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    let mirror_json = |m: &Mirror| {
        serde_json::json!({
            "domain": m.domain,
            "contract": hex32(&m.contract),
            "token": hex32(&m.token),
        })
    };
    let mirrors: Vec<serde_json::Value> = state
        .settlement
        .mirrors
        .mirrors_of(object)
        .iter()
        .map(mirror_json)
        .collect();
    let notices: Vec<serde_json::Value> = state
        .settlement
        .mirrors
        .notices
        .iter()
        .filter(|(_, n)| n.commitment == *object)
        .map(|(id, n)| {
            serde_json::json!({
                "id": id,
                "mirror": mirror_json(&n.mirror),
                "deletionFact": hex32(&n.deletion_fact),
                "height": n.height,
            })
        })
        .collect();
    serde_json::json!({
        "object": hex32(object),
        "mirrors": mirrors,
        "notices": notices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mirror(domain: DomainId, token: u8) -> Mirror {
        Mirror {
            domain,
            contract: [0xC0; 32],
            token: [token; 32],
        }
    }

    #[test]
    fn a_deletion_notifies_every_mirror_once() {
        let mut registry = MirrorRegistry::default();
        let object = [7u8; 32];
        registry.register(object, mirror(1, 1)).unwrap();
        registry.register(object, mirror(2, 2)).unwrap();
        assert_eq!(
            registry.register(object, mirror(1, 1)),
            Err(MirrorError::Duplicate)
        );
        let fact = [9u8; 32];
        assert_eq!(registry.on_deletion(&object, fact, 10), 2);
        assert!(registry.mirrors_of(&object).is_empty());
        assert_eq!(registry.notices_for(1).len(), 1);
        assert_eq!(registry.notices_for(2)[0].1.deletion_fact, fact);
        // A second deletion of the same commitment notifies no one.
        assert_eq!(registry.on_deletion(&object, fact, 11), 0);
        registry.expire(10 + FACT_TTL_BLOCKS);
        assert!(registry.is_empty());
    }

    #[test]
    fn an_object_holds_a_bounded_mirror_set() {
        let mut registry = MirrorRegistry::default();
        let object = [1u8; 32];
        for token in 0..MAX_MIRRORS_PER_OBJECT {
            let token = u8::try_from(token).unwrap();
            registry.register(object, mirror(3, token)).unwrap();
        }
        assert_eq!(
            registry.register(object, mirror(3, 0xFF)),
            Err(MirrorError::Full)
        );
        let before = registry.root();
        registry.unregister(&object, &mirror(3, 0)).unwrap();
        assert_ne!(registry.root(), before);
        assert_eq!(
            registry.unregister(&object, &mirror(3, 0)),
            Err(MirrorError::Unknown)
        );
    }

    #[test]
    fn content_and_deletion_values_commit_every_field() {
        let record = ContentRecord {
            commitment: [1; 32],
            content_id: [2; 32],
            owner: [3; 32],
            visibility: VisibilityClass::Sealed,
            paid_through_epoch: 40,
            custody_healthy: true,
        };
        let unhealthy = ContentRecord {
            custody_healthy: false,
            ..record
        };
        let listed = ContentRecord {
            visibility: VisibilityClass::Listed,
            ..record
        };
        assert_ne!(record.value_hash(), unhealthy.value_hash());
        assert_ne!(record.value_hash(), listed.value_hash());
        let fact = content_record_fact(&record, 5);
        assert_eq!(fact.domain, HUB_DOMAIN);
        assert_eq!(fact.subject, record.commitment);
        assert_eq!(fact.finality_ref, hub_block_ref(5));
        let deleted = DeletionRecord {
            commitment: [1; 32],
            kind: TombstoneKind::OwnerDeleted,
            epoch: 3,
        };
        let taken_down = DeletionRecord {
            kind: TombstoneKind::Takedown,
            ..deleted
        };
        assert_ne!(deleted.value_hash(), taken_down.value_hash());
        assert_ne!(
            deletion_fact(&deleted, 5).id(),
            content_record_fact(&record, 5).id()
        );
    }
}
