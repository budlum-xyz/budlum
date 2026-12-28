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
//! * **`ContentCustody`**: where the custody of a commitment stands (the
//!   placement, lost holders, renewals waiting, whether it fully stands).
//!   Produced on request like the record: `ContentFactTx::ProveCustody`.
//! * **`Deletion`**: the chain writes it itself when an object leaves the
//!   registry (an owner deletion, an expiry or a takedown), at the end of the
//!   block that removed it. Its first prover is the chain (the zero address),
//!   so its usage fee is burned whole.
//!
//! These three leave the hub only from LDF-final checkpoints: until the
//! checkpoint that recorded one is final, the hub refuses to let it be named
//! or consumed ([`crate::settlement::registries::SettlementRegistries::usable_fact`])
//! and its read view says it is not final.
//!
//! A domain that keeps its block data in B.U.D. names the object that holds
//! it ([`DomainDataRegistry`]); a custody proof of that object that finds the
//! custody standing sets `data_availability` in the guarantee of the
//! domain's facts up to the height the object covers, and an epoch boundary
//! that finds the custody fallen clears it.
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
//! block apply path runs [`record_deletions`] before the state root, the
//! epoch boundary runs [`DomainDataRegistry::refresh`], and
//! `bud_getContentMirrors` reads [`mirrors_json`]; the record and mirror
//! types are what those doors store and hash.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::bud::content_id::ContentIdKind;
use crate::bud::holdings::HolderFlag;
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

/// The value of a `ContentCustody` fact: where the custody of an object
/// stands in the epoch it was proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyRecord {
    /// The object commitment (the fact's subject).
    pub commitment: ObjectKey,
    /// The epoch whose seed placed the object, once placed.
    pub placement_epoch: Option<u64>,
    /// Digest of the directory snapshot the placement read (zero before).
    pub directory: [u8; 32],
    /// Whether every first-placement holder acknowledged its shares.
    pub confirmed: bool,
    /// Holders lost in this object.
    pub lost_holders: u32,
    /// Renewed shares not acknowledged yet.
    pub open_renewals: u32,
    /// The hub epoch of the proof.
    pub epoch: u64,
    /// Whether the custody fully stands.
    pub healthy: bool,
}

impl CustodyRecord {
    /// The custody record of a live object in `epoch`.
    #[must_use]
    pub fn of(commitment: &ObjectKey, entry: &ObjectEntry, epoch: u64) -> Self {
        let custody = &entry.custody;
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        Self {
            commitment: *commitment,
            placement_epoch: custody.placement.as_ref().map(|p| p.epoch),
            directory: custody
                .placement
                .as_ref()
                .map_or([0u8; 32], |p| p.directory),
            confirmed: entry.custody_confirmed,
            lost_holders: count(
                custody
                    .flags
                    .values()
                    .filter(|f| matches!(f, HolderFlag::Lost { .. }))
                    .count(),
            ),
            open_renewals: count(custody.renewals.iter().filter(|r| !r.acked).count()),
            epoch,
            healthy: entry.custody_stands(),
        }
    }

    /// The fact's value hash.
    #[must_use]
    pub fn value_hash(&self) -> [u8; 32] {
        let placement = self.placement_epoch.map_or([0u8; 9], |epoch| {
            let mut tagged = [1u8; 9];
            for (slot, byte) in tagged.iter_mut().skip(1).zip(epoch.to_le_bytes()) {
                *slot = byte;
            }
            tagged
        });
        hash_fields_bytes(&[
            b"BDLM_CONTENT_CUSTODY_V1",
            &self.commitment,
            &placement,
            &self.directory,
            &[u8::from(self.confirmed)],
            &self.lost_holders.to_le_bytes(),
            &self.open_renewals.to_le_bytes(),
            &self.epoch.to_le_bytes(),
            &[u8::from(self.healthy)],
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
pub(crate) fn content_record_fact(record: &ContentRecord, height: u64) -> Fact {
    hub_fact(
        FactKind::ContentRecord,
        record.commitment,
        record.value_hash(),
        height,
    )
}

/// The `ContentCustody` fact of a live object at `height`.
#[must_use]
pub(crate) fn custody_fact(record: &CustodyRecord, height: u64) -> Fact {
    hub_fact(
        FactKind::ContentCustody,
        record.commitment,
        record.value_hash(),
        height,
    )
}

/// The `Deletion` fact of a deleted object at `height`.
#[must_use]
pub(crate) fn deletion_fact(record: &DeletionRecord, height: u64) -> Fact {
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
    /// Whether its deletion fact has expired at `at`.
    const fn expired(&self, at: u64) -> bool {
        at >= self.height.saturating_add(FACT_TTL_BLOCKS)
    }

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
    pub(crate) fn mirrors_of(&self, object: &ObjectKey) -> Vec<Mirror> {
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
    pub(crate) fn unregister(
        &mut self,
        object: &ObjectKey,
        mirror: &Mirror,
    ) -> Result<(), MirrorError> {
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
    pub(crate) fn on_deletion(
        &mut self,
        object: &ObjectKey,
        deletion_fact: FactId,
        height: u64,
    ) -> usize {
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
        self.notices.retain(|_, n| !n.expired(height));
    }

    /// Whether [`Self::expire`] at `height` finds anything.
    fn holds_expired(&self, height: u64) -> bool {
        self.notices.values().any(|n| n.expired(height))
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

/// The object that holds a domain's block data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainData {
    /// The object.
    pub object: ObjectKey,
    /// The last domain height whose block data the object holds.
    pub through_height: u64,
    /// The hub height of the custody proof that found the custody standing;
    /// `None` until one does, and again once the custody falls.
    pub custody_proven_at: Option<u64>,
}

/// The objects that hold domains' block data, and whether a custody proof
/// stands behind each.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainDataRegistry {
    bindings: BTreeMap<DomainId, DomainData>,
}

/// Why a domain data binding was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainDataError {
    /// The binding does not move past the height already covered.
    #[error("domain {domain} data is held through height {held}; a new object covers more")]
    NotForward {
        /// The domain.
        domain: DomainId,
        /// The height already covered.
        held: u64,
    },
}

impl DomainDataRegistry {
    /// Whether no domain names its data.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// The data binding of `domain`.
    #[must_use]
    pub fn get(&self, domain: DomainId) -> Option<&DomainData> {
        self.bindings.get(&domain)
    }

    /// Whether some domain's block data is in `object`.
    #[must_use]
    pub fn holds(&self, object: &ObjectKey) -> bool {
        self.bindings.values().any(|d| d.object == *object)
    }

    /// Name `object` as holding the block data of `domain` through
    /// `through_height`. A new object starts without a custody proof.
    ///
    /// # Errors
    ///
    /// [`DomainDataError::NotForward`] when the binding covers no height
    /// past the one already covered.
    pub fn bind(
        &mut self,
        domain: DomainId,
        object: ObjectKey,
        through_height: u64,
    ) -> Result<(), DomainDataError> {
        let held = self.bindings.get(&domain).map_or(0, |d| d.through_height);
        if through_height <= held {
            return Err(DomainDataError::NotForward { domain, held });
        }
        self.bindings.insert(
            domain,
            DomainData {
                object,
                through_height,
                custody_proven_at: None,
            },
        );
        Ok(())
    }

    /// The blocks of `domain` above `height` are gone: the object it names
    /// covers no more than the ones that stay.
    pub(crate) fn cap(&mut self, domain: DomainId, height: u64) {
        if let Some(data) = self.bindings.get_mut(&domain) {
            data.through_height = data.through_height.min(height);
        }
    }

    /// Drop the binding of `domain`, a domain that left the registry.
    pub fn forget_domain(&mut self, domain: DomainId) {
        self.bindings.remove(&domain);
    }

    /// A custody proof of `object` at hub height `height`: set the flag of
    /// every domain whose data it holds when the custody stands, clear it
    /// otherwise. Returns how many domains it touched.
    pub(crate) fn on_custody_proof(
        &mut self,
        object: &ObjectKey,
        healthy: bool,
        height: u64,
    ) -> usize {
        let mut touched = 0usize;
        for data in self.bindings.values_mut().filter(|d| d.object == *object) {
            data.custody_proven_at = healthy.then_some(height);
            touched = touched.saturating_add(1);
        }
        touched
    }

    /// The epoch-boundary step: clear the flag of every domain whose object
    /// is gone or whose custody no longer stands.
    pub fn refresh(&mut self, stands: impl Fn(&ObjectKey) -> bool) {
        for data in self.bindings.values_mut() {
            if data.custody_proven_at.is_some() && !stands(&data.object) {
                data.custody_proven_at = None;
            }
        }
    }

    /// Whether the block data of `domain` at `height` is held under a
    /// custody a proof found standing.
    #[must_use]
    pub fn available(&self, domain: DomainId, height: u64) -> bool {
        self.bindings
            .get(&domain)
            .is_some_and(|d| d.custody_proven_at.is_some() && height <= d.through_height)
    }

    /// The registry's commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let rows: Vec<[u8; 32]> = self
            .bindings
            .iter()
            .map(|(domain, d)| {
                let proven = d.custody_proven_at.map_or([0u8; 9], |h| {
                    let mut tagged = [1u8; 9];
                    for (slot, byte) in tagged.iter_mut().skip(1).zip(h.to_le_bytes()) {
                        *slot = byte;
                    }
                    tagged
                });
                hash_fields_bytes(&[
                    b"BDLM_DOMAIN_DATA_V1",
                    &domain.to_le_bytes(),
                    &d.object,
                    &d.through_height.to_le_bytes(),
                    &proven,
                ])
            })
            .collect();
        let mut fields: Vec<&[u8]> = Vec::with_capacity(rows.len().saturating_add(1));
        fields.push(b"BDLM_DOMAIN_DATA_REGISTRY_V1");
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
    /// Record the `ContentCustody` fact of a live object; the sender is its
    /// first prover. Every domain whose block data the object holds gets
    /// `data_availability` when the custody stands, and loses it when not.
    ProveCustody {
        /// The object.
        object: ObjectKey,
    },
    /// Name the object that holds a domain's block data through a domain
    /// height. Only the domain's operator names it: the hub checks that the
    /// object is live and the height committed, and the operator's bond
    /// answers for what the object holds.
    BindDomainData {
        /// The domain.
        domain: DomainId,
        /// The object.
        object: ObjectKey,
        /// The last domain height the object holds.
        through_height: u64,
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
                .record_priced_fact(
                    content_record_fact(&record, height),
                    ctx.sender,
                    ctx.fee,
                    None,
                )
                .map_err(refused)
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
        ContentFactTx::ProveCustody { object } => {
            let entry = state
                .bud
                .object(object)
                .ok_or_else(|| refused(format!("{} is not a live object", hex::encode(object))))?;
            let record = CustodyRecord::of(object, entry, state.epoch_index);
            state
                .record_priced_fact(custody_fact(&record, height), ctx.sender, ctx.fee, None)
                .map_err(refused)?;
            state
                .settlement
                .domain_data
                .on_custody_proof(object, record.healthy, height);
            Ok(())
        }
        ContentFactTx::BindDomainData {
            domain,
            object,
            through_height,
        } => {
            let registered = state
                .settlement
                .domains
                .get(*domain)
                .ok_or_else(|| refused(format!("unknown domain {domain}")))?;
            if registered.operator != Some(ctx.sender) {
                return Err(refused("only the domain's operator names its data"));
            }
            if *through_height > registered.last_committed_height {
                return Err(refused(format!(
                    "domain {domain} has committed through {} only",
                    registered.last_committed_height
                )));
            }
            if state.bud.object(object).is_none() {
                return Err(refused(format!(
                    "{} is not a live object",
                    hex::encode(object)
                )));
            }
            state
                .settlement
                .domain_data
                .bind(*domain, *object, *through_height)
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
        // between), once by its owner and once by a takedown: the second has
        // another value under the same id and the first keeps the record. It
        // proves the deletion to the mirrors of either upload.
        if let Err(error) = state
            .settlement
            .facts
            .record(fact, Address::zero(), height, None)
        {
            tracing::debug!("deletion of {}: {error}", hex::encode(commitment));
        }
        if state.settlement.facts.live(&id, height).is_some() {
            state
                .settlement
                .mirrors
                .on_deletion(&commitment, id, height);
        }
        // Data that is gone is available to nobody, from this block on and
        // not from the next epoch boundary on.
        state
            .settlement
            .domain_data
            .on_custody_proof(&commitment, false, height);
    }
    state.settlement.mirrors.change_if(
        |mirrors| mirrors.holds_expired(height),
        |mirrors| mirrors.expire(height),
    );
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
            // A mirror acts on the notice once its deletion fact may leave
            // the hub: the checkpoint that recorded it is LDF-final.
            let final_ = state.settlement.hub_final(n.height);
            serde_json::json!({
                "id": id,
                "mirror": mirror_json(&n.mirror),
                "deletionFact": hex32(&n.deletion_fact),
                "height": n.height,
                "final": final_,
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
    fn a_domain_data_binding_moves_forward_and_follows_its_custody() {
        let mut registry = DomainDataRegistry::default();
        let object = [4u8; 32];
        registry.bind(9, object, 100).unwrap();
        assert_eq!(
            registry.bind(9, [5; 32], 100),
            Err(DomainDataError::NotForward {
                domain: 9,
                held: 100
            })
        );
        assert!(!registry.available(9, 50));
        assert_eq!(registry.on_custody_proof(&object, true, 7), 1);
        assert!(registry.available(9, 100));
        assert!(!registry.available(9, 101));
        assert!(!registry.available(8, 1));
        let proven = registry.root();
        registry.refresh(|_| true);
        assert_eq!(registry.root(), proven);
        registry.refresh(|_| false);
        assert!(!registry.available(9, 50));
        assert_ne!(registry.root(), proven);
        // A new object starts without a proof.
        registry.on_custody_proof(&object, true, 8);
        registry.bind(9, [5; 32], 200).unwrap();
        assert!(!registry.available(9, 50));
    }

    #[test]
    fn a_custody_value_commits_every_field() {
        let record = CustodyRecord {
            commitment: [1; 32],
            placement_epoch: Some(3),
            directory: [2; 32],
            confirmed: true,
            lost_holders: 0,
            open_renewals: 0,
            epoch: 5,
            healthy: true,
        };
        for other in [
            CustodyRecord {
                placement_epoch: None,
                ..record
            },
            CustodyRecord {
                lost_holders: 1,
                ..record
            },
            CustodyRecord {
                open_renewals: 1,
                ..record
            },
            CustodyRecord {
                healthy: false,
                ..record
            },
            CustodyRecord { epoch: 6, ..record },
        ] {
            assert_ne!(record.value_hash(), other.value_hash());
        }
        let fact = custody_fact(&record, 9);
        assert_eq!(fact.kind, FactKind::ContentCustody);
        assert_eq!(fact.domain, HUB_DOMAIN);
        assert_eq!(fact.subject, record.commitment);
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
