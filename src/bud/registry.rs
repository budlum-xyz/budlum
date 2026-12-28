//! The B.U.D. chain state: objects, references, custody and audits.
//!
//! This is the state machine behind `BudTx`. Every map is ordered, no
//! step reads a clock (windows are epochs, converted from seconds by the
//! chain parameters), and every refusal leaves the state unchanged, so two
//! nodes that apply the same transactions reach the same
//! [`BudRegistry::state_root`].
//!
//! * Dedup: the public index maps a public content digest to the live object
//!   that holds it. Registering public content that is already held stores
//!   nothing new and returns the existing commitment. Sealed content never
//!   reads or writes the public index, so dedup reveals nothing about it.
//! * References: every bound NFT adds one reference. Burning an NFT, or the
//!   expiry of the object, removes references; at zero the object's custody
//!   ends and a tombstone is written. An `Expired` or `OwnerDeleted`
//!   tombstone blocks no new upload of the same content and is pruned after
//!   the retention time; a governance `Takedown` refuses the content id for
//!   everyone, and an object others stand on is kept until they are gone.
//! * Placement: a record registered in epoch `e` is placed by rule at the
//!   start of epoch `e + 3`, from that epoch's HCLE seed and the custodian
//!   directory. No transaction names holders and no block content enters the
//!   seed; audits alone draw from the boundary block's entropy.
//! * Custody: the holders acknowledge, then audits run per (object, holder).
//!   A missed audit makes the holder `Suspect`; only staying unseen for the
//!   class loss time (one day Full, seven days Mobile) makes it `Lost`. A lost
//!   share is renewed on a new holder with fresh symbols from the committed
//!   space; the lost holder can take it back with a reclaim until the renewal
//!   is acknowledged. A miss withholds the window's reward; it never slashes.
//!
//! `src/execution/executor.rs` applies transactions to it and `src/bud/rpc.rs`
//! reads it.

use super::content_id::{ContentId, ContentIdKind};
use super::custody::{holder_draw, reclaim_challenges, sub_block_count, CustodyProof};
use super::dedup_index::DedupIndex;
use super::delete::{check_same_owner_dependency, GrantShredAuth, ShredOutcome};
use super::fees::{
    distribute_object_endowment_epoch, renewal_fee_epochs, split_storage_fee,
    storage_fee_for_epochs, FeeRecord, FeeSplit, ObjectEndowment, ShareRewardInput,
    PRESENCE_PPM_SCALE,
};
use super::grants::{GrantBudError, GrantPolicy, GrantRow};
pub use super::holdings::{
    Custody, HolderFlag, LiveShare, ObjectRoots, OpenAudit, Placement, Renewal, SegmentSpace,
    ShareHealth, SymbolRoot, View,
};
use super::key_release::{
    check_board_capsule, select_members, BoardKey, Consumption, KeyReleaseError, BOARD_THRESHOLD,
    MAX_BOARD_CAPSULE_DAYS,
};
use super::lineage::{LineageError, Transition, TransitionKind};
use super::params::{BudParams, RetireMode};
use super::pipeline::ObjectRecord;
use super::placement::{
    renewal_holder, segment_space, Class, Directory, Durability, Holder, Rule, Share, Uneven,
    RULE_1, RULE_2,
};
use super::reference::{select_successor, Sketch, SketchIndex, FIND_BASE_LIMIT};
use super::segment::Segmentation;
use super::view::{PaidViewReceipt, MIN_PAID_VIEW_FEE_ATOMS};
use super::visibility::{Move as VisibilityMove, Visibility};
use crate::consensus::ldf::sig::Lane;
use crate::core::chunk_map::ChunkMap;
use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::{keyed_leaf, root_of_leaves};
use crate::core::shared::Shared;
use crate::data_market::sale::{
    BoardRelease, ListingTerms, SaleBook, SaleError, SaleFlow, SaleMode,
};
use crate::tokenomics::pool_deposit::occupancy_floor;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of bound NFT references tracked on a single B.U.D. object.
const MAX_OBJECT_REFERENCES: usize = 4096;
/// Maximum concurrent unpruned paid-view receipts across the entire registry.
const MAX_PAID_VIEWS: usize = 65_536;
/// View grants, revoked ones included until they would have ended, before
/// another one locks a deposit. A grant may name any last epoch, so without
/// one a base fee bought a row every later root hashes for good.
pub(crate) const FREE_VIEW_GRANTS: usize = 100_000;
/// Most view grants the registry holds, revoked ones included.
const MAX_VIEW_GRANTS: usize = 10_000_000;
/// Catalog pointers before another one locks a deposit: a pointer is never
/// taken out.
pub(crate) const FREE_CATALOGS: usize = 100_000;
/// Most catalog pointers the registry holds.
const MAX_CATALOGS: usize = 10_000_000;
/// Maximum concurrent unpruned paid-view receipts tracked for one object.
const MAX_PAID_VIEWS_PER_OBJECT: usize = 1024;
/// Maximum concurrent unpruned paid-view receipts one payer may hold per object.
const MAX_PAID_VIEWS_PER_PAYER_OBJECT: usize = 8;
/// An audit draw tries this many segments for one the holder holds.
const AUDIT_SEGMENT_TRIES: u64 = 8;
/// The highest ESI a symbol space may reach (RFC 6330 ESIs are 24-bit).
const MAX_ESI: u64 = 1 << 24;

/// The state-root tag. V2 commits every serialized field and exact index.
const REGISTRY_TAG: &[u8] = b"BDLM_BUD_REGISTRY_V1";

/// The domain of the Key Release Board digest (`key_release_v1`).
const KEY_RELEASE_TAG: &[u8] = b"bud/key-release-root/v1";

/// Domain tag of the keyed tree the registry root is.
const BUD_ROOT_TREE_DOMAIN: &[u8] = b"BDLM_BUD_ROOT_TREE_V1";

fn object_leaf_key(key: &ObjectKey) -> Vec<u8> {
    let mut k = b"obj/".to_vec();
    k.extend_from_slice(key);
    k
}

/// The digest of what an object record says: owner, content identity,
/// commitment, profile, codec, segments root and paid-through epoch. A light
/// client recomputes it from the record it was handed.
#[must_use]
fn object_record_digest(
    key: &ObjectKey,
    owner: &Address,
    record: &ObjectRecord,
    expires_at: u64,
) -> [u8; 32] {
    let content_kind = match record.content_id.kind {
        ContentIdKind::Public => 0u8,
        ContentIdKind::Sealed => 1u8,
    };
    let profile = record.profile;
    let id = profile.id.to_le_bytes();
    let symbol_size = profile.symbol_size.to_le_bytes();
    let fps = profile.fps.to_le_bytes();
    let k_max = profile.k_max.to_le_bytes();
    let codec = record.codec.to_le_bytes();
    let content_len = record.content_id.len.to_le_bytes();
    let object_len = record.object_len.to_le_bytes();
    let symbols = record.symbols_per_segment.to_le_bytes();
    let expires = expires_at.to_le_bytes();
    let reference = record.reference.encode();
    let kind = [content_kind];
    let qr_version = [profile.qr_version];
    let mut fields: Vec<&[u8]> = vec![
        b"BDLM_BUD_OBJECT_RECORD_V2",
        key,
        owner,
        &kind,
        &record.content_id.digest,
        &content_len,
        &object_len,
        &record.commitment,
        &id,
        &qr_version,
        &symbol_size,
        &fps,
        &k_max,
        &codec,
        &symbols,
        &record.segments_root,
        &expires,
    ];
    // A record naming no base and no sketch hashes as before; one that does
    // adds one more length-prefixed field, so the two never collide.
    if !record.reference.is_default() {
        fields.push(&reference);
    }
    let placement = record.placement_fields();
    if let Some(p) = &placement {
        fields.push(p);
    }
    hash_fields_bytes(&fields)
}

const fn class_name(class: Class) -> &'static str {
    match class {
        Class::Full => "Full",
        Class::Mobile => "Mobile",
    }
}

const fn health_name(health: ShareHealth) -> &'static str {
    match health {
        ShareHealth::Pending => "pending",
        ShareHealth::Healthy => "healthy",
        ShareHealth::Suspect => "suspect",
        ShareHealth::Lost => "lost",
        ShareHealth::Gone => "gone",
        ShareHealth::Releasing => "releasing",
    }
}

/// The JSON form of [`ObjectRoots`], read back by [`roots_from_json`].
#[must_use]
pub fn roots_json(roots: &ObjectRoots) -> serde_json::Value {
    serde_json::json!({
        "segments_root": hex::encode(roots.segments_root),
        "segments": roots.segments,
        "symbols_per_segment": roots.symbols_per_segment,
        "tail_symbols": roots.tail_symbols,
        "spaces": roots.spaces.iter().map(|r| serde_json::json!({
            "segment": r.segment,
            "root": hex::encode(r.root),
            "first_esi": r.first_esi,
            "count": r.count,
        })).collect::<Vec<_>>(),
    })
}

/// Read [`ObjectRoots`] back from [`roots_json`].
#[must_use]
pub fn roots_from_json(val: &serde_json::Value) -> Option<ObjectRoots> {
    let hex32 = |v: &serde_json::Value| -> Option<[u8; 32]> {
        let s = v.as_str()?;
        hex::decode(s.strip_prefix("0x").unwrap_or(s))
            .ok()?
            .try_into()
            .ok()
    };
    let spaces = val
        .get("spaces")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|r| {
                    Some(SegmentSpace {
                        segment: r.get("segment")?.as_u64()?,
                        root: hex32(r.get("root")?)?,
                        first_esi: u32::try_from(r.get("first_esi")?.as_u64()?).ok()?,
                        count: u32::try_from(r.get("count")?.as_u64()?).ok()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(ObjectRoots {
        segments_root: hex32(val.get("segments_root")?)?,
        segments: val.get("segments")?.as_u64()?,
        symbols_per_segment: u32::try_from(val.get("symbols_per_segment")?.as_u64()?).ok()?,
        // A server older than rule 2 does not send the field.
        tail_symbols: match val.get("tail_symbols") {
            Some(v) => u32::try_from(v.as_u64()?).ok()?,
            None => 0,
        },
        spaces,
    })
}

fn renewal_json(r: &Renewal) -> serde_json::Value {
    serde_json::json!({
        "segment": r.segment,
        "replaces": hex::encode(r.replaces),
        "validator": hex::encode(r.share.validator),
        "class": class_name(r.share.class),
        "first_esi": r.share.first_esi,
        "symbols": r.share.symbols,
        "repairer": hex::encode(r.repairer),
        "assigned_epoch": r.assigned_epoch,
        "acked": r.acked,
    })
}

const fn class_tag(class: Class) -> u8 {
    match class {
        Class::Full => 0,
        Class::Mobile => 1,
    }
}

/// The digest of an object's custody state: references, endowment, the
/// placement, the acknowledgment bitmap and every exception.
fn object_state_digest(o: &ObjectEntry) -> [u8; 32] {
    let mut acc = hash_fields_bytes(&[b"BDLM_BUD_OBJECT_STATE_V2", b"empty"]);
    let mut fold = |fields: &[&[u8]]| {
        let mut all: Vec<&[u8]> = vec![b"BDLM_BUD_OBJECT_STATE_V2", &acc];
        all.extend_from_slice(fields);
        acc = hash_fields_bytes(&all);
    };
    fold(&[
        b"endowment",
        &(o.references.len() as u64).to_le_bytes(),
        &o.endowment.fee_record.user_physical_bytes.to_le_bytes(),
        &o.endowment
            .fee_record
            .decentralization_physical_bytes
            .to_le_bytes(),
        &o.endowment.total_deposited.to_le_bytes(),
        &o.endowment.remaining_balance.to_le_bytes(),
        &o.endowment.gateway_paid.to_le_bytes(),
        &o.endowment.forfeited_to_security_pool.to_le_bytes(),
        &[u8::from(o.custody_confirmed)],
    ]);
    if o.endowment.rate > 0 {
        fold(&[b"rate", &o.endowment.rate.to_le_bytes()]);
    }
    let c = &o.custody;
    fold(&[b"due", &c.due_epoch.to_le_bytes()]);
    if c.bounds > 0 {
        fold(&[b"bounds", &c.bounds.to_le_bytes()]);
    }
    if let Some(p) = c.placement {
        fold(&[b"placed", &p.epoch.to_le_bytes(), &p.seed, &p.directory]);
    }
    fold(&[b"acks", &c.acks]);
    if let Some(u) = c.uneven {
        fold(&[
            b"uneven",
            &u.full.to_le_bytes(),
            &u.faults.to_le_bytes(),
            &[u.class.tag()],
            &u.fault_ppm.to_le_bytes(),
            &u.max_mobile.to_le_bytes(),
            &u.mobile_extra_ppm.to_le_bytes(),
            &[u8::from(c.settled)],
        ]);
    }
    if c.uneven.is_none() && c.settled {
        fold(&[b"settled"]);
    }
    for (h, bytes) in &c.withheld {
        fold(&[b"withheld", h, &bytes.to_le_bytes()]);
    }
    for (h, amount) in &c.forfeits {
        fold(&[b"forfeit", h, &amount.to_le_bytes()]);
    }
    for (h, flag) in &c.flags {
        match flag {
            HolderFlag::Suspect { since, misses } => {
                fold(&[b"suspect", h, &since.to_le_bytes(), &misses.to_le_bytes()]);
            }
            HolderFlag::Lost { since } => fold(&[b"lost", h, &since.to_le_bytes()]),
            HolderFlag::Gone { since } => fold(&[b"gone", h, &since.to_le_bytes()]),
            HolderFlag::Releasing { since, unseen } => fold(&[
                b"releasing",
                h,
                &since.to_le_bytes(),
                &[u8::from(unseen.is_some())],
                &unseen.unwrap_or(0).to_le_bytes(),
            ]),
        }
    }
    for (h, a) in &c.audits {
        fold(&[
            b"audit",
            h,
            &a.audit.segment.to_le_bytes(),
            &a.audit.position.to_le_bytes(),
            &a.audit.sub_block.to_le_bytes(),
            &a.deadline.to_le_bytes(),
        ]);
    }
    for r in &c.renewals {
        fold(&[
            b"renewal",
            &r.segment.to_le_bytes(),
            &r.replaces,
            &r.share.validator,
            &[class_tag(r.share.class)],
            &r.share.first_esi.to_le_bytes(),
            &r.share.symbols.to_le_bytes(),
            &r.repairer,
            &r.assigned_epoch.to_le_bytes(),
            &[u8::from(r.acked)],
        ]);
        if r.same_symbols {
            fold(&[b"same-symbols"]);
        }
    }
    for (segment, cursor) in &c.cursors {
        fold(&[b"cursor", &segment.to_le_bytes(), &cursor.to_le_bytes()]);
    }
    for s in &c.spaces {
        fold(&[
            b"space",
            &s.segment.to_le_bytes(),
            &s.root,
            &s.first_esi.to_le_bytes(),
            &s.count.to_le_bytes(),
        ]);
    }
    for segment in &c.exhausted {
        fold(&[b"exhausted", &segment.to_le_bytes()]);
    }
    for nft in &o.references {
        fold(&[b"ref", nft]);
    }
    acc
}

/// One object's leaf of the registry root.
fn object_leaf(key: &ObjectKey, o: &ObjectEntry) -> [u8; 32] {
    hash_fields_bytes(&[
        b"BDLM_BUD_OBJECT_LEAF_V1",
        &object_record_digest(key, &o.owner, &o.record, o.expires_at),
        &object_state_digest(o),
    ])
}

/// An object record proven against a `bud_root`
/// (`BudRegistry::prove_object`).
///
/// Convenience: the type of the inclusion proofs in a `LineageEvidence`, which `src/bud/tx.rs`
/// carries in `CompleteRetire`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BudObjectInclusion {
    pub key: ObjectKey,
    pub owner: Address,
    pub record: ObjectRecord,
    pub expires_at: u64,
    /// The digest of the object's custody state, carried rather than opened.
    pub state_digest: [u8; 32],
    pub proof: crate::core::module_tree::KeyedMerkleProof,
}

impl BudObjectInclusion {
    /// Check the record against `bud_root`, for example the one a finalized
    /// global header V12 carries.
    #[must_use]
    pub fn verify(&self, bud_root: &[u8; 32]) -> bool {
        let leaf = hash_fields_bytes(&[
            b"BDLM_BUD_OBJECT_LEAF_V1",
            &object_record_digest(&self.key, &self.owner, &self.record, self.expires_at),
            &self.state_digest,
        ]);
        crate::core::module_tree::verify_keyed(
            BUD_ROOT_TREE_DOMAIN,
            bud_root,
            &object_leaf_key(&self.key),
            &leaf,
            &self.proof,
        )
    }
}

/// The live objects. A copy of the registry shares every object nobody
/// wrote to since, and each object keeps its leaf of the registry root.
type ObjectMap = ChunkMap<ObjectKey, Shared<ObjectEntry>>;

pub use bud_core::ids::{Address, NftId, ObjectKey};

/// Why a commitment was retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TombstoneKind {
    /// The paid lifetime ended. Anyone may upload the content again.
    Expired,
    /// The owner deleted it. Anyone may upload the same content again: a
    /// new record, a new owner, a new fee.
    OwnerDeleted,
    /// Governance took the public content down. Its content id stays
    /// refused until governance lifts the takedown.
    Takedown,
}

impl TombstoneKind {
    const fn tag(self) -> &'static [u8] {
        match self {
            Self::Expired => b"expired",
            Self::OwnerDeleted => b"owner_deleted",
            Self::Takedown => b"takedown",
        }
    }

    /// The name RPC answers with.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::OwnerDeleted => "owner_deleted",
            Self::Takedown => "takedown",
        }
    }
}

/// A retired commitment: why, and when.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Tombstone {
    /// Why the commitment was retired.
    pub kind: TombstoneKind,
    /// The epoch it was retired in.
    pub epoch: u64,
}

/// One priced layout of a storage plan.
///
/// Convenience: the type of a `StoragePlan` quote; `src/bud/rpc.rs` answers plan requests with
/// `storage_plan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlanQuote {
    /// The object bytes stored.
    pub object_len: u64,
    /// Its segments.
    pub segments: u64,
    /// The source symbols of its largest segment.
    pub max_source_symbols: u32,
    /// The physical bytes the placement rule can take, which the fee prices.
    pub user_physical_bytes: u64,
    /// The storage fee for the lifetime.
    pub fee_atoms: u64,
}

/// What one durability class costs and gives for the planned object.
///
/// Convenience: the prices of `StoragePlan`, which `src/bud/rpc.rs` answers
/// with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClassQuote {
    /// The class.
    pub class: Durability,
    /// Full holders that may vanish while every segment still decodes.
    pub fault_tolerance: u32,
    /// The physical bytes the fee prices.
    pub user_physical_bytes: u64,
    /// The storage fee for the lifetime.
    pub fee_atoms: u64,
}

/// What [`BudRegistry::storage_plan`] answers.
///
/// Convenience: what `storage_plan` returns; `src/bud/rpc.rs` answers plan requests with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoragePlan {
    /// Stored on its own.
    pub standalone: PlanQuote,
    /// Stored as a delta against a base, when asked.
    pub derivative: Option<PlanQuote>,
    /// Full custodians in the current directory.
    pub full_holders: u32,
    /// The Full custodians a registration needs.
    pub needed_holders: u32,
    /// Whether a registration would be admitted now.
    pub registrable: bool,
    /// Holders that may vanish while every segment still decodes.
    pub fault_tolerance: u32,
    /// Symbols each Full holder keeps of the largest segment.
    pub symbols_per_holder: u32,
    /// The epoch whose seed draws the placement.
    pub placement_epoch: u64,
    /// The lifetime priced.
    pub lifetime_epochs: u64,
    /// The symbols every segment commits: the repair space the chain's
    /// parameters set, which a registered record must carry.
    pub symbols_per_segment: u32,
    /// The epoch the plan was drawn at: a client dates a grant's expiry
    /// and a lifetime from it.
    pub epoch: u64,
    /// The chain's epochs per day, which turn days into epochs.
    pub epochs_per_day: u64,
    /// The chain's ceiling on one object; longer content is stored as parts
    /// and a reference map.
    pub max_object_bytes: u64,
    /// The shortest lifetime the chain admits, in epochs.
    pub min_lifetime_epochs: u64,
    /// Object bytes the network still takes before it is full.
    pub capacity_left_bytes: u64,
    /// The reference share an open map pays on borrowed bytes, in ppm.
    pub reference_share_ppm: u32,
    /// Seconds per epoch, which turn hours and dates into epochs.
    pub epoch_secs: u64,
    /// The chain's size and session limits, which a client codes and
    /// uploads within.
    pub limits: super::limits::BudLimits,
    /// Whether public records carry their content's name and QR videos
    /// register.
    #[serde(default)]
    pub named: bool,
    /// What a QR video may lean on.
    #[serde(default)]
    pub refs: super::params::RefParams,
    /// The placement rule a record registered now must be coded for.
    pub placement_rule: u8,
    /// The durability class the plan prices.
    pub class: Durability,
    /// The placement numbers the last segment's space follows from.
    pub placement: super::params::PlacementParams,
    /// The three classes' prices for the planned object, once rule 2 is
    /// open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classes: Option<[ClassQuote; 3]>,
    /// How full the network is, in ppm: of what Full holders offer under
    /// custody rule 2, of what it admits before it.
    pub utilization_ppm: u32,
    /// The fullness this epoch is priced by, in ppm.
    #[serde(default)]
    pub price_fullness_ppm: u32,
    /// The epoch's price per GiB-year, in atoms.
    #[serde(default)]
    pub price_per_gib_year: u64,
    /// That price in hundredths of the listed one.
    #[serde(default)]
    pub price_x100: u64,
    /// Bytes placed on Mobile holders, on top of what uploaders pay for.
    pub mobile_bytes: u64,
    /// Content longer than one object, when asked with `content_len`: its
    /// parts, its levels of maps and the whole fee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composite: Option<super::composite::CompositeQuote>,
    /// A map's three fee items, when asked with `map_bases`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub map_fees: Option<MapFees>,
}

/// One object.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectEntry {
    /// The record the uploader registered.
    pub record: ObjectRecord,
    /// The uploader.
    pub owner: Address,
    /// Bound NFTs.
    pub references: BTreeSet<NftId>,
    /// The last epoch the object is paid for.
    pub expires_at: u64,
    /// The custody state: placement, acknowledgments and exceptions.
    pub custody: Custody,
    /// Custody Endowment accounting for this object.
    #[serde(default)]
    pub endowment: ObjectEndowment,
    /// True once every first-placement holder acknowledged. Only
    /// custody-confirmed objects earn a deletion tombstone so an
    /// unconfirmed squatter cannot permanently poison a commitment.
    #[serde(default)]
    pub custody_confirmed: bool,
}

impl ObjectEntry {
    /// Whether the object's custody fully stands: placed, acknowledged by
    /// every first-placement holder, no holder lost and no renewal waiting.
    #[must_use]
    pub fn custody_stands(&self) -> bool {
        self.custody_confirmed
            && self.custody.placement.is_some()
            && !self
                .custody
                .flags
                .values()
                .any(|f| matches!(f, HolderFlag::Lost { .. }))
            && self.custody.renewals.iter().all(|r| r.acked)
    }
}

test_visible! {
    /// Where a wallet's catalog stands: the catalog tag, derived from the
    /// wallet's data root, to its owner and the latest catalog object. A new
    /// device holding only the seed derives the tag and reads the pointer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct CatalogPointer {
        /// The account that set the pointer first; only it moves the pointer.
        pub owner: Address,
        /// The latest catalog object, a sealed object the owner registered.
        pub object: ObjectKey,
        /// The epoch the pointer last moved.
        pub epoch: u64,
    }
}

/// On-chain record of a paid G8 fallback decode authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PaidViewRecord {
    /// Payer who funded the view.
    pub payer: Address,
    /// Target public object commitment.
    pub object: ObjectKey,
    /// Paid fee in BUD base units (`>= MIN_PAID_VIEW_FEE_ATOMS`).
    pub amount_atoms: u64,
    /// Epoch in which the payment was recorded.
    pub paid_at_epoch: u64,
    /// Whether this fallback-view receipt has already been redeemed.
    #[serde(default)]
    pub consumed: bool,
}

/// One replacement of an object: a second, better representation of the same
/// content.
///
/// The content id never changes. The replacement only moves which object
/// carries the content: the references move at the proposal, the old shares
/// stay until every new share is confirmed, and the old commitment redirects
/// to the new one.
///
/// Convenience: what `replacement` returns; `src/execution/executor.rs` checks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Replacement {
    /// The object that carries the content now.
    pub new: ObjectKey,
    /// The proposer: a Full validator of the old placement group, or the
    /// owner when the content is sealed.
    pub proposer: Address,
    /// The content id. It is the same before and after.
    pub content: ContentId,
    /// The replaced object's length in bytes.
    pub old_object_len: u64,
    /// The new object's length in bytes.
    pub new_object_len: u64,
    /// The epoch the replacement was proposed in.
    pub proposed_at: u64,
    /// True once every new share is confirmed and the old shares are
    /// released. A finalized record is the redirect for the old commitment.
    pub finalized: bool,
}

/// One dependent moved off a retiring base: its old and new object, and
/// the epoch its replacement became final.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Rebase {
    /// The dependent before.
    pub old: ObjectKey,
    /// The object that carries its content now.
    pub new: ObjectKey,
    /// The epoch the replacement became final, once it did.
    pub settled_at: Option<u64>,
}

/// A base on its way out ([`super::reference`]): `Retiring` until every
/// dependent stands on a successor, then deleted by `CompleteRetire`.
///
/// Convenience: what `retirement` returns; `src/bud/rpc.rs` serves it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Retirement {
    /// `OwnerDeleted` for a burn or a delete, `Takedown` for governance.
    pub kind: TombstoneKind,
    /// The epoch the retirement began.
    pub began_at: u64,
    /// The NFT left `Burning` and its holder: deleted only at completion.
    pub burning: Option<(NftId, Address)>,
    /// The successor drawn among the dependents, and the epoch of the draw.
    pub successor: Option<(ObjectKey, u64)>,
    /// The dependents moved so far.
    pub rebases: Vec<Rebase>,
    /// How the base retires: a handover to a drawn owner, or rebases onto
    /// a successor base. A record written before handovers existed is a
    /// rebase.
    #[serde(default = "rebase_mode")]
    pub mode: RetireMode,
}

const fn rebase_mode() -> RetireMode {
    RetireMode::Rebase
}

/// A handover that moved an object to a new owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HandedOver {
    /// The epoch of the draw.
    pub epoch: u64,
    /// The owner before.
    pub from: Address,
}

/// What removing an object, or its owner's last NFT on it, does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// Nothing stands on it: it is deleted.
    Delete,
    /// Others stand on it: ownership passes to one of them at the draw.
    Handover,
    /// Only foreign dependents stand on it and the chain retires by rebase.
    Rebase,
    /// Only the owner's own dependents stand on it: refused.
    HasOwnDependents,
}

/// A moved NFT's lineage, as `CompleteRetire` carries it: the chain from
/// the mint through the move, and the old and new records proven against
/// checkpoint roots.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LineageEvidence {
    /// The NFT.
    pub nft: NftId,
    /// Its whole chain, the move last.
    pub links: Vec<Transition>,
    /// The head the NFT record holds once the move is written: filled by
    /// the executor from the NFT registry, never read from the sender.
    #[serde(default)]
    pub head: [u8; 32],
    /// The old object's record at a checkpoint: the epoch and the proof.
    pub old_inclusion: (u64, BudObjectInclusion),
    /// The new object's record at a checkpoint.
    pub new_inclusion: (u64, BudObjectInclusion),
    /// The public object holding the zkVM lineage proof.
    pub proof_object: ObjectKey,
}

/// An NFT a retirement moves from a dependent's old object to its new one:
/// a succession for the successor's NFTs, a rebind for the rest.
///
/// Convenience: what `retire_moves` lists; `src/bud/rpc.rs` serves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetireMove {
    /// The NFT.
    pub nft: NftId,
    /// Its holder.
    pub holder: Address,
    /// The dependent before.
    pub old: ObjectKey,
    /// The object after.
    pub new: ObjectKey,
    /// `Succession` or `Rebind`.
    pub kind: TransitionKind,
    /// The epoch the move became final: the link's epoch.
    pub epoch: u64,
}

/// Why a storage transaction was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// The record is malformed (segment count, roots, lengths).
    BadRecord(&'static str),
    /// The record does not fit the placement rule (its committed space).
    BadPlacement(&'static str),
    /// A QR video whose first symbol, content or sources are not its
    /// record's.
    BadFilm(super::film::FilmError),
    /// Fewer Full custodians than the fault base needs.
    NotEnoughHolders {
        /// Full custodians in the directory.
        full: u32,
        /// Full custodians the rule needs.
        needed: u32,
    },
    /// No such object.
    UnknownObject,
    /// The object was deleted.
    Tombstoned,
    /// Governance took this public content down; no one may upload it.
    TakenDown,
    /// The validator holds as many declines as the chain allows.
    DeclineLimit,
    /// No such NFT reference.
    UnknownNft,
    /// The NFT is already bound.
    NftAlreadyBound,
    /// The signer is not the one this transaction needs.
    NotAuthorized,
    /// A lifetime of zero, or one that overflows.
    BadLifetime,
    /// The proof answers no open audit, or fails.
    BadProof,
    /// The reclaim, release or space change does not apply.
    BadRepair(&'static str),
    /// The codec is not open: an object carrying it could never produce its
    /// content again on the viewer's device.
    CodecNotOpen(u16),
    /// View-grant issuance or revocation failed validation.
    Grant(GrantBudError),
    /// A dependent delta or derived object attempted cross-owner base binding.
    CrossOwnerDependency,
    /// A sealed base still has its owner's derivatives: a social delete
    /// takes them first.
    HasDependents,
    /// Object replacement failed `ContentId` or placement-group attestation checks.
    BadReplacement(super::replace::ReplaceError),
    /// Mobile custody quota outside `[mobile_quota_min_bytes, mobile_quota_max_bytes]`.
    BadQuota(super::limits::LimitError),
    /// On-chain G8 paid fallback view payment was invalid or already recorded.
    InvalidPaidView(&'static str),
    /// A record's base does not qualify, or the record and its base
    /// disagree ([`super::reference`]).
    BadBase(&'static str),
    /// A retirement step does not apply, yet or any more.
    Retire(&'static str),
    /// A lineage chain does not prove what it claims.
    BadLineage(LineageError),
    /// A Polen sale step was refused.
    Sale(SaleError),
    /// The object is listed, or sold and locked against its seller until
    /// this epoch.
    SaleLocked(u64),
    /// The storage fee does not fit the fee arithmetic.
    FeeOverflow,
    /// An upload ticket does not take this.
    BadTicket(&'static str),
    /// `epoch + lifetime` does not fit an epoch number.
    LifetimeOverflow,
    /// The lifetime is shorter than the chain's floor
    /// ([`BudParams::min_lifetime_epochs`]).
    LifetimeTooShort {
        /// The shortest lifetime the chain admits, in epochs.
        min_epochs: u64,
    },
    /// The network cannot hold this object: the live object bytes would
    /// pass the share of the Full custodians' capacity the chain fills.
    CapacityExceeded {
        /// Object bytes the network still takes.
        capacity_left: u64,
    },
    /// A public network takes records only under the registered profile
    /// their id names.
    ForeignProfile,
    /// An acknowledgment batch that is empty, too long or not strictly
    /// ascending.
    BadAckBatch(&'static str),
    /// An entry of an acknowledgment batch confirms no share of the signer.
    AckConfirmsNothing {
        /// The entry.
        object: ObjectKey,
    },
    /// A party record step was refused, naming the rule.
    Party(&'static str),
    /// The NFT is bound to a party record and does not move.
    PartyBound,
    /// A shorter object may not take the place of the one named, and why.
    Reencode(&'static str),
}

impl From<GrantBudError> for RegistryError {
    fn from(e: GrantBudError) -> Self {
        Self::Grant(e)
    }
}

mod blind;
mod book;
mod maps;
mod outer;
mod tickets;
mod volumes;
pub use blind::{BlindBook, Counted, Opened, PriceVote, Purchase, Season};
use book::BookPlaces;
pub use book::{CustodyBook, MAX_ACK_EXCEPTIONS};
mod films;
pub use maps::{MapEntry, MapFees};
pub use outer::OuterEntry;
pub use tickets::{
    ticket_account, ticket_id, TicketClaim, TicketPayout, TicketRefund, TicketTerms, UploadTicket,
};
pub use volumes::{BoundMember, Compaction, VolumeBook, VolumeEntry};

mod reencode;
mod reencode_sealed;
pub use reencode::{
    reencode_account, BondOut, ReencodeBook, ReencodeOffer, ReencodeQuote, ReencodeRecord,
    ReencodeStage,
};
pub use reencode_sealed::SealedReencode;

mod party_records;
mod pointers;
pub use party_records::{party_record_key, PartyClaim, PartyRecord};
pub use pointers::Pointer;

/// An RPC read of the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudQuery {
    /// One object by commitment.
    Object(ObjectKey),
    /// Placement, share confirmation, and physical-byte endowment details for one object.
    Placement(ObjectKey),
    /// The shares one validator holds.
    Custody(Address),
    /// One unlinkable view grant by `grant_tag`.
    Grant([u8; 32]),
    /// One unlinkable view grant by `grant_tag` evaluated at `current_epoch`.
    GrantAt([u8; 32], u64),
    /// Resolve an NFT binding (`NftId`) to its live/replaced object metadata.
    Nft(NftId),
    /// The live shares of one segment of one object, with the object's
    /// roots: what a reader fetches symbols by.
    Segment(ObjectKey, u64),
    /// A wallet catalog's pointer by its catalog tag.
    Catalog([u8; 32]),
}

/// The most objects one `CustodyAckBatch` acknowledges.
pub const MAX_ACK_BATCH: usize = 1_024;

/// The most objects one custody page carries.
pub const MAX_CUSTODY_PAGE: usize = 256;

/// The most rows one custody page looks at.
const MAX_CUSTODY_SCAN: usize = 65_536;

/// The most segments one custody page works out the shares of, but for its
/// first object: each ranks the whole directory.
const MAX_CUSTODY_SEGMENTS: u64 = 2_048;

/// What a registration did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registered {
    /// A new object was stored.
    New(ObjectKey),
    /// The public content is already held; nothing new was stored.
    Deduplicated(ObjectKey),
}

/// The registry. It serializes as flat lists, so a JSON snapshot (which
/// cannot key a map by a byte array) carries it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(from = "FlatRegistry", into = "FlatRegistry")]
pub struct BudRegistry {
    #[serde(with = "crate::core::map_keys")]
    objects: ObjectMap,
    /// Content digest to the live object holding it. Lookups run through the
    /// node-local filter in front of it (the dedup index module).
    public_index: DedupIndex,
    #[serde(with = "crate::core::map_keys")]
    nfts: BTreeMap<NftId, (ObjectKey, Address)>,
    #[serde(with = "crate::core::map_keys")]
    tombstones: BTreeMap<ObjectKey, Tombstone>,
    /// Public content digests governance took down: refused at registration
    /// whoever uploads them.
    takedowns: BTreeSet<[u8; 32]>,
    /// Objects taken down while other objects still stand on them: kept for
    /// their dependents, refused as a new base, deleted when the last
    /// dependent is gone.
    retiring: BTreeSet<ObjectKey>,
    /// `(content digest, validator)` to the last epoch the decline holds.
    declines: BTreeMap<([u8; 32], Address), u64>,
    /// Custody rewards earned and not paid yet.
    custody_credits: BTreeMap<Address, u64>,
    presence_ppm: BTreeMap<Address, u32>,
    forfeited_pool_total: u64,
    #[serde(with = "crate::core::map_keys")]
    grants: BTreeMap<[u8; 32], GrantRow>,
    /// A grant revoked before its end, to its last epoch: kept only until
    /// then, since an expired grant is refused by its own expiry.
    revoked_grants: BTreeMap<[u8; 32], u64>,
    #[serde(with = "crate::core::map_keys")]
    base_deps: BTreeMap<ObjectKey, BTreeSet<ObjectKey>>,
    validator_quotas: BTreeMap<Address, u64>,
    /// The old commitment to its replacement. A record stays here after it
    /// finalizes: it is the redirect the old commitment answers with.
    #[serde(with = "crate::core::map_keys")]
    replacements: BTreeMap<ObjectKey, Replacement>,
    /// Verified on-chain paid G8 fallback view receipts (`receipt_id -> record`).
    #[serde(with = "crate::core::map_keys")]
    paid_views: BTreeMap<[u8; 32], PaidViewRecord>,
    /// Wallet catalog pointers by catalog tag.
    #[serde(with = "crate::core::map_keys")]
    catalogs: BTreeMap<[u8; 32], CatalogPointer>,
    /// Pointers by account and tag.
    #[serde(with = "crate::core::map_keys")]
    pointers: BTreeMap<(Address, [u8; 32]), Pointer>,
    /// Seated Key Release Board keys.
    board_keys: BTreeMap<Address, BoardKey>,
    /// The members a board grant's capsule names, by grant tag.
    board_grants: BTreeMap<[u8; 32], Vec<Address>>,
    /// Consumed board grants and their release fees, by grant tag.
    consumptions: BTreeMap<[u8; 32], Consumption>,
    /// Bases retiring through a successor.
    retirements: BTreeMap<ObjectKey, Retirement>,
    /// Objects a handover moved to a new owner: the epoch of the draw and
    /// the former owner. Kept while the object lives.
    #[serde(with = "crate::core::map_keys")]
    handovers: BTreeMap<ObjectKey, HandedOver>,
    /// Reference maps: the bases each copies from, its parts, its depth.
    #[serde(with = "crate::core::map_keys")]
    maps: BTreeMap<ObjectKey, MapEntry>,
    /// Each part, to the map it is a part of.
    #[serde(with = "crate::core::map_keys")]
    part_of: BTreeMap<ObjectKey, ObjectKey>,
    /// Parts deleted maps left, with the owner each was queued for, in
    /// order; the epoch step deletes them (a bounded number at a time).
    cascade: Vec<(ObjectKey, Address)>,
    /// Party records, by record key.
    #[serde(with = "crate::core::map_keys")]
    party_records: BTreeMap<[u8; 32], PartyRecord>,
    /// NFTs bound to party records: the record and the party that bound it.
    #[serde(with = "crate::core::map_keys")]
    party_nfts: BTreeMap<NftId, ([u8; 32], Address)>,
    /// The registry root at the start of each epoch while a retirement is
    /// open: the checkpoint roots a lineage's record inclusions are checked
    /// against.
    epoch_roots: BTreeMap<u64, [u8; 32]>,
    /// The node-local similarity index: not consensus state, rebuilt from
    /// the records' sketches.
    sketch_index: SketchIndex,
    /// The chain's B.U.D. parameters, from genesis and governance.
    params: BudParams,
    /// The placement bounds decisions replaced, oldest first, as the most
    /// Full and the most Mobile holders of a segment: those of the objects
    /// registered before each decision ([`Custody::bounds`]).
    past_bounds: Vec<(u32, u32)>,
    /// The custodian directory of the current epoch.
    directory: Directory,
    /// Directory snapshots that placed live objects, by digest.
    #[serde(with = "crate::core::map_keys")]
    snapshots: BTreeMap<[u8; 32], Directory>,
    /// The current epoch and its challenge seed: audits and reclaim
    /// challenges are drawn from it, so it binds the block entropy and stays
    /// unknown until the epoch opens.
    epoch: u64,
    epoch_seed: [u8; 32],
    /// The HCLE epoch seed of the current epoch: placement, renewal holders,
    /// retirement successors and board members are drawn from it, so no
    /// block content moves them.
    selection_seed: [u8; 32],
    /// Polen listings, sales in flight and sale locks.
    sales: SaleBook,
    /// What custody rule 2 keeps by holder instead of by object.
    book: CustodyBook,
    /// Volumes, the members NFTs are bound to, and upload tickets.
    shelf: VolumeBook,
    /// Shorter objects proposed for those that stand.
    reencode: ReencodeBook,
    /// Blind tickets, and what they pay for by the name of its owner.
    blind: BlindBook,
    /// Objects removed since the block-end step last drained them
    /// ([`BudRegistry::take_deletions`]).
    deletions: PendingDeletions,
    /// NFTs a handover burned, with their holders, waiting for the epoch
    /// step to burn them in the NFT registry
    /// ([`BudRegistry::take_nft_burns`]).
    nft_burns: PendingBurns,
    /// Node-local indexes rebuilt from the objects on load; never part of
    /// the state root.
    local: LocalIndexes,
}

/// Indexes a node keeps beside the registry so per-epoch work reads only
/// what is due. Not state: rebuilt from the objects when a snapshot loads,
/// and equal whatever it holds.
#[derive(Debug, Clone, Default)]
struct LocalIndexes {
    /// Live object bytes (`object_len` summed over live objects).
    stored_object_bytes: u128,
    /// Billed physical bytes of live objects: what Full holders keep.
    physical_bytes: u128,
    /// Physical bytes of live objects on Mobile holders.
    mobile_bytes: u128,
    /// `expires_at` to the objects that may end then. An entry can be stale
    /// (the object renewed or left); [`BudRegistry::expire`] checks each
    /// against the object before it acts.
    expiry: BTreeMap<u64, BTreeSet<ObjectKey>>,
    /// Paid view receipts by the object they pay for. Stale entries are
    /// checked against the receipt.
    paid_views_by_object: BTreeMap<ObjectKey, BTreeSet<[u8; 32]>>,
    /// Objects waiting for their placement, by the epoch whose seed draws
    /// it.
    awaiting_placement: BTreeMap<u64, BTreeSet<ObjectKey>>,
    /// Whether the last transaction paid a gateway its share.
    pays_gateway: bool,
    /// What the last transaction's fees left to its gateway.
    gateway_share: u64,
    /// Where the rows of the custody book are.
    places: BookPlaces,
    /// Public objects by the name a QR video calls their content.
    names: BTreeMap<super::film::FilmName, BTreeSet<ObjectKey>>,
}

impl PartialEq for LocalIndexes {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for LocalIndexes {}

impl LocalIndexes {
    fn count(&mut self, entry: &ObjectEntry) {
        let fee = entry.endowment.fee_record;
        self.stored_object_bytes = self
            .stored_object_bytes
            .saturating_add(u128::from(entry.record.object_len));
        self.physical_bytes = self
            .physical_bytes
            .saturating_add(u128::from(fee.user_physical_bytes));
        self.mobile_bytes = self
            .mobile_bytes
            .saturating_add(u128::from(fee.decentralization_physical_bytes));
    }

    fn name(&mut self, key: ObjectKey, entry: &ObjectEntry) {
        if let Some(name) = entry.record.reference.name {
            self.names.entry(name).or_default().insert(key);
        }
    }

    fn unname(&mut self, key: &ObjectKey, entry: &ObjectEntry) {
        let Some(name) = entry.record.reference.name else {
            return;
        };
        if let Some(keys) = self.names.get_mut(&name) {
            keys.remove(key);
            if keys.is_empty() {
                self.names.remove(&name);
            }
        }
    }

    fn uncount(&mut self, entry: &ObjectEntry) {
        let fee = entry.endowment.fee_record;
        self.stored_object_bytes = self
            .stored_object_bytes
            .saturating_sub(u128::from(entry.record.object_len));
        self.physical_bytes = self
            .physical_bytes
            .saturating_sub(u128::from(fee.user_physical_bytes));
        self.mobile_bytes = self
            .mobile_bytes
            .saturating_sub(u128::from(fee.decentralization_physical_bytes));
    }

    fn rebuild(objects: &ObjectMap, paid_views: &BTreeMap<[u8; 32], PaidViewRecord>) -> Self {
        let mut local = Self::default();
        for (key, entry) in objects.iter() {
            local.count(entry);
            local.name(*key, entry);
            local
                .expiry
                .entry(entry.expires_at)
                .or_default()
                .insert(*key);
            if entry.custody.placement.is_none() {
                local
                    .awaiting_placement
                    .entry(entry.custody.due_epoch)
                    .or_default()
                    .insert(*key);
            }
        }
        for (id, rec) in paid_views {
            local
                .paid_views_by_object
                .entry(rec.object)
                .or_default()
                .insert(*id);
        }
        local
    }
}

/// The objects a block removed, waiting for the block-end step that turns
/// each into a `Deletion` fact. Not state: drained within the block that
/// wrote it, never serialized, and equal whatever it holds.
#[derive(Debug, Clone, Default)]
struct PendingDeletions(Vec<(ObjectKey, Tombstone)>);

impl PartialEq for PendingDeletions {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for PendingDeletions {}

/// The NFTs a handover draw burned, waiting for the epoch step that burns
/// them in the NFT registry. Not state: drained in the same epoch step that
/// wrote it, never serialized, and equal whatever it holds.
#[derive(Debug, Clone, Default)]
struct PendingBurns(Vec<(NftId, Address)>);

impl PartialEq for PendingBurns {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for PendingBurns {}

/// The serialized form of [`BudRegistry`].
#[derive(serde::Serialize, serde::Deserialize)]
struct FlatRegistry {
    objects: Vec<(ObjectKey, Shared<ObjectEntry>)>,
    public_index: Vec<([u8; 32], ObjectKey)>,
    nfts: Vec<(NftId, (ObjectKey, Address))>,
    tombstones: Vec<(ObjectKey, Tombstone)>,
    #[serde(default)]
    takedowns: Vec<[u8; 32]>,
    #[serde(default)]
    retiring: Vec<ObjectKey>,
    declines: Vec<(([u8; 32], Address), u64)>,
    #[serde(default)]
    custody_credits: Vec<(Address, u64)>,
    #[serde(default)]
    presence_ppm: Vec<(Address, u32)>,
    #[serde(default)]
    forfeited_pool_total: u64,
    #[serde(default)]
    grants: Vec<([u8; 32], GrantRow)>,
    #[serde(default)]
    revoked_grants: Vec<([u8; 32], u64)>,
    #[serde(default)]
    base_deps: Vec<(ObjectKey, Vec<ObjectKey>)>,
    #[serde(default)]
    validator_quotas: Vec<(Address, u64)>,
    #[serde(default)]
    replacements: Vec<(ObjectKey, Replacement)>,
    #[serde(default)]
    paid_views: Vec<([u8; 32], PaidViewRecord)>,
    #[serde(default)]
    catalogs: Vec<([u8; 32], CatalogPointer)>,
    #[serde(default)]
    pointers: Vec<((Address, [u8; 32]), Pointer)>,
    #[serde(default)]
    board_keys: Vec<(Address, BoardKey)>,
    #[serde(default)]
    board_grants: Vec<([u8; 32], Vec<Address>)>,
    #[serde(default)]
    consumptions: Vec<([u8; 32], Consumption)>,
    #[serde(default)]
    retirements: Vec<(ObjectKey, Retirement)>,
    #[serde(default)]
    handovers: Vec<(ObjectKey, HandedOver)>,
    #[serde(default)]
    maps: Vec<(ObjectKey, MapEntry)>,
    #[serde(default)]
    part_of: Vec<(ObjectKey, ObjectKey)>,
    #[serde(default)]
    cascade: Vec<(ObjectKey, Address)>,
    #[serde(default)]
    party_records: Vec<([u8; 32], PartyRecord)>,
    #[serde(default)]
    party_nfts: Vec<(NftId, ([u8; 32], Address))>,
    #[serde(default)]
    epoch_roots: Vec<(u64, [u8; 32])>,
    #[serde(default)]
    params: BudParams,
    #[serde(default)]
    past_bounds: Vec<(u32, u32)>,
    #[serde(default)]
    directory: Directory,
    #[serde(default)]
    snapshots: Vec<([u8; 32], Directory)>,
    #[serde(default)]
    epoch: u64,
    #[serde(default)]
    epoch_seed: [u8; 32],
    #[serde(default)]
    selection_seed: [u8; 32],
    #[serde(default)]
    sales: SaleBook,
    #[serde(default)]
    book: CustodyBook,
    #[serde(default)]
    shelf: VolumeBook,
    #[serde(default)]
    reencode: ReencodeBook,
    #[serde(default)]
    blind: BlindBook,
}

impl From<BudRegistry> for FlatRegistry {
    fn from(r: BudRegistry) -> Self {
        Self {
            objects: r.objects.iter().map(|(k, o)| (*k, o.clone())).collect(),
            public_index: r.public_index.into_iter().collect(),
            nfts: r.nfts.into_iter().collect(),
            tombstones: r.tombstones.into_iter().collect(),
            takedowns: r.takedowns.into_iter().collect(),
            retiring: r.retiring.into_iter().collect(),
            declines: r.declines.into_iter().collect(),
            custody_credits: r.custody_credits.into_iter().collect(),
            presence_ppm: r.presence_ppm.into_iter().collect(),
            forfeited_pool_total: r.forfeited_pool_total,
            grants: r.grants.into_iter().collect(),
            revoked_grants: r.revoked_grants.into_iter().collect(),
            base_deps: r
                .base_deps
                .into_iter()
                .map(|(k, set)| (k, set.into_iter().collect()))
                .collect(),
            validator_quotas: r.validator_quotas.into_iter().collect(),
            replacements: r.replacements.into_iter().collect(),
            paid_views: r.paid_views.into_iter().collect(),
            catalogs: r.catalogs.into_iter().collect(),
            pointers: r.pointers.into_iter().collect(),
            board_keys: r.board_keys.into_iter().collect(),
            board_grants: r.board_grants.into_iter().collect(),
            consumptions: r.consumptions.into_iter().collect(),
            retirements: r.retirements.into_iter().collect(),
            handovers: r.handovers.into_iter().collect(),
            maps: r.maps.into_iter().collect(),
            part_of: r.part_of.into_iter().collect(),
            cascade: r.cascade,
            party_records: r.party_records.into_iter().collect(),
            party_nfts: r.party_nfts.into_iter().collect(),
            epoch_roots: r.epoch_roots.into_iter().collect(),
            params: r.params,
            past_bounds: r.past_bounds,
            directory: r.directory,
            snapshots: r.snapshots.into_iter().collect(),
            epoch: r.epoch,
            epoch_seed: r.epoch_seed,
            selection_seed: r.selection_seed,
            sales: r.sales,
            book: r.book,
            shelf: r.shelf,
            reencode: r.reencode,
            blind: r.blind,
        }
    }
}

impl From<FlatRegistry> for BudRegistry {
    fn from(f: FlatRegistry) -> Self {
        let objects: ObjectMap = f.objects.into_iter().collect();
        let sketch_index = sketch_index_of(&objects);
        Self {
            objects,
            public_index: f.public_index.into_iter().collect(),
            nfts: f.nfts.into_iter().collect(),
            tombstones: f.tombstones.into_iter().collect(),
            takedowns: f.takedowns.into_iter().collect(),
            retiring: f.retiring.into_iter().collect(),
            declines: f.declines.into_iter().collect(),
            custody_credits: f.custody_credits.into_iter().collect(),
            presence_ppm: f.presence_ppm.into_iter().collect(),
            forfeited_pool_total: f.forfeited_pool_total,
            grants: f.grants.into_iter().collect(),
            revoked_grants: f.revoked_grants.into_iter().collect(),
            base_deps: f
                .base_deps
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().collect()))
                .collect(),
            validator_quotas: f.validator_quotas.into_iter().collect(),
            replacements: f.replacements.into_iter().collect(),
            paid_views: f.paid_views.into_iter().collect(),
            catalogs: f.catalogs.into_iter().collect(),
            pointers: f.pointers.into_iter().collect(),
            board_keys: f.board_keys.into_iter().collect(),
            board_grants: f.board_grants.into_iter().collect(),
            consumptions: f.consumptions.into_iter().collect(),
            retirements: f.retirements.into_iter().collect(),
            handovers: f.handovers.into_iter().collect(),
            maps: f.maps.into_iter().collect(),
            part_of: f.part_of.into_iter().collect(),
            cascade: f.cascade,
            party_records: f.party_records.into_iter().collect(),
            party_nfts: f.party_nfts.into_iter().collect(),
            epoch_roots: f.epoch_roots.into_iter().collect(),
            sketch_index,
            params: f.params,
            past_bounds: f.past_bounds,
            directory: f.directory,
            snapshots: f.snapshots.into_iter().collect(),
            epoch: f.epoch,
            epoch_seed: f.epoch_seed,
            selection_seed: f.selection_seed,
            sales: f.sales,
            book: f.book,
            shelf: f.shelf,
            reencode: f.reencode,
            blind: f.blind.indexed(),
            deletions: PendingDeletions::default(),
            nft_burns: PendingBurns::default(),
            local: LocalIndexes::default(),
        }
        .with_local_indexes()
    }
}

/// Index `entry` under its sketch when it may serve as a base: public,
/// standalone, not refusing dependents.
fn index_entry(index: &mut SketchIndex, key: &ObjectKey, entry: &ObjectEntry) {
    let refs = &entry.record.reference;
    if entry.record.content_id.kind == ContentIdKind::Public && refs.base.is_none() && !refs.no_base
    {
        if let Some(sketch) = refs.sketch {
            index.insert(*key, sketch);
        }
    }
}

/// The similarity index of `objects`, rebuilt after a snapshot loads.
fn sketch_index_of(objects: &ObjectMap) -> SketchIndex {
    let mut index = SketchIndex::default();
    for (key, entry) in objects.iter() {
        index_entry(&mut index, key, entry);
    }
    index
}

/// The reference fields agree with the record: a base codec (10, 11, 12)
/// names a base and only a base codec does; a derivative carries no sketch
/// and no `no_base` (it is never a base itself); sealed content carries no
/// sketch, since only public content is indexed, and never codes against a
/// shared dictionary, which serves public content only.
fn check_reference_fields(record: &ObjectRecord) -> Result<(), RegistryError> {
    let refs = &record.reference;
    let base_codec = matches!(
        record.codec,
        bud_codec::codecs::DERIVATION
            | bud_codec::codecs::VERSION_DELTA
            | bud_codec::codecs::SHARED_DICTIONARY
    );
    if base_codec != refs.base.is_some() {
        return Err(RegistryError::BadBase(
            "a base codec names a base, no other does",
        ));
    }
    if refs.base.is_some() && (refs.sketch.is_some() || refs.no_base) {
        return Err(RegistryError::BadBase("a derivative is never a base"));
    }
    if record.content_id.kind == ContentIdKind::Sealed && refs.sketch.is_some() {
        return Err(RegistryError::BadBase("sealed content carries no sketch"));
    }
    if record.content_id.kind == ContentIdKind::Sealed
        && record.codec == bud_codec::codecs::SHARED_DICTIONARY
    {
        return Err(RegistryError::BadBase(
            "a shared dictionary serves public content only",
        ));
    }
    if refs.base == Some(record.commitment) {
        return Err(RegistryError::BadBase("an object is not its own base"));
    }
    // The name is what a cover calls public content by: a derivative or a
    // map is no source, and a sealed content's name says what it is.
    if refs.name.is_some()
        && (record.content_id.kind == ContentIdKind::Sealed
            || refs.base.is_some()
            || record.codec == bud_codec::REFERENCE_MAP)
    {
        return Err(RegistryError::BadBase("only public content has a name"));
    }
    // A video is found by its traces, never by a sketch: no delta stands on
    // it. What it leans on is in the map field.
    if record.codec == bud_codec::QRV {
        if record.content_id.kind == ContentIdKind::Sealed
            || refs.sketch.is_some()
            || refs.name.is_none()
        {
            return Err(RegistryError::BadBase(
                "a public QR video has a name and no sketch",
            ));
        }
        return Ok(());
    }
    // A map names its bases through its own field and nothing else; codec
    // 28 is a map's public codec and only a map's.
    let map_codec = record.codec == bud_codec::REFERENCE_MAP;
    if let Some(map) = &refs.map {
        if refs.base.is_some() || refs.sketch.is_some() || refs.no_base {
            return Err(RegistryError::BadBase(
                "a map names its bases in its own field only",
            ));
        }
        let want = match record.content_id.kind {
            ContentIdKind::Public => bud_codec::REFERENCE_MAP,
            ContentIdKind::Sealed => bud_codec::RAW,
        };
        if record.codec != want || map.base_count == 0 {
            return Err(RegistryError::BadBase("a map's codec or base count"));
        }
    } else if map_codec {
        return Err(RegistryError::BadBase("codec 28 is a map's"));
    }
    Ok(())
}

/// Check a record against the chain's limits and the placement rule: one
/// committed space per segment, wide enough for the first placement and
/// its repairs, under the protocol ceiling.
/// A fee computation that does not fit is refused by name; a zero input is
/// a zero lifetime (a zero physical size never reaches the fee).
const fn fee_error(e: super::fees::FeeError) -> RegistryError {
    match e {
        super::fees::FeeError::ArithmeticOverflow => RegistryError::FeeOverflow,
        _ => RegistryError::BadLifetime,
    }
}

fn check_record(
    record: &ObjectRecord,
    params: &BudParams,
    epoch: u64,
) -> Result<(), RegistryError> {
    // The ceiling bounds the object, never the content: content longer than
    // one object is stored as parts named by a reference map.
    params
        .limits
        .admit_object(record.object_len)
        .map_err(|_| RegistryError::BadRecord("object length exceeds the chain ceiling"))?;
    let seg = Segmentation::new(record.object_len, &record.profile)
        .ok_or(RegistryError::BadRecord("profile"))?;
    if seg.count() == 0 {
        return Err(RegistryError::BadRecord(
            "an object has at least one segment",
        ));
    }
    if record.segments_root == [0u8; 32] {
        return Err(RegistryError::BadRecord("zero segments root"));
    }
    check_reference_fields(record)?;
    if record.reference.name.is_some() && !params.qrv_rule_1_at(epoch) {
        return Err(RegistryError::BadRecord("names open with qrv_rule_1"));
    }
    if record.spaces().widest() > super::pipeline::MAX_SYMBOLS_PER_SEGMENT {
        return Err(RegistryError::BadPlacement(
            "symbols_per_segment above the protocol ceiling",
        ));
    }
    let open = if params.custody_rule_2_at(epoch) {
        RULE_2
    } else {
        RULE_1
    };
    if record.placement_rule != open {
        return Err(RegistryError::BadPlacement(
            "the record is coded for another placement rule than the open one",
        ));
    }
    if open == RULE_2 {
        // Every number follows from the class and the layout, so there is
        // one right value and nothing for an uploader to pick.
        let last = u32::try_from(seg.last_source_symbols())
            .map_err(|_| RegistryError::BadRecord("segment"))?;
        let space = |k: u32| segment_space(k, record.class, &params.placement);
        if u64::from(record.symbols_per_segment) != space(record.profile.k_max)
            || u64::from(record.tail_symbols) != space(last)
        {
            return Err(RegistryError::BadPlacement(
                "the committed space is not the one the class and the layout give",
            ));
        }
        return Ok(());
    }
    if record.class != Durability::Kale || record.tail_symbols != 0 {
        return Err(RegistryError::BadPlacement(
            "durability classes open with custody rule 2",
        ));
    }
    // A layout has at most two distinct `k` values (the full segments and
    // the last one): checking both checks every segment, whatever the count.
    for k in [
        seg.max_source_symbols_per_segment(),
        seg.last_source_symbols(),
    ] {
        if seg.full_segments() == 0 && k != seg.last_source_symbols() {
            continue;
        }
        let k = u32::try_from(k).map_err(|_| RegistryError::BadRecord("segment"))?;
        let space = super::placement::repair_space(
            k,
            params.repair.space_multiplier,
            params.placement.max_full_holders,
        );
        if u64::from(record.symbols_per_segment) < space {
            return Err(RegistryError::BadPlacement(
                "the committed space is smaller than the repair space",
            ));
        }
    }
    Ok(())
}

/// Refuse a second registration of an owner's object under another class: the
/// class was priced and placed once, for the object's whole life.
fn refuse_other_class(stored: &ObjectRecord, asked: &ObjectRecord) -> Result<(), RegistryError> {
    if stored.class == asked.class {
        Ok(())
    } else {
        Err(RegistryError::BadRecord(
            "a stored object's durability class cannot change",
        ))
    }
}

/// The capacity of a directory: `q_min * n * (n' - f') / n'`, where `n` is
/// the Full custodian count, `q_min` the smallest Full quota (read at the
/// Full floor), `n' = min(n, max_full_holders)` and `f' = (n' - 1) / 3`.
fn directory_capacity(directory: &Directory, max_full_holders: u32) -> u128 {
    let full: Vec<u64> = directory
        .holders()
        .iter()
        .filter(|h| h.class == super::placement::Class::Full)
        .map(|h| h.quota_bytes.max(super::placement::FULL_QUOTA_FLOOR_BYTES))
        .collect();
    let Some(q_min) = full.iter().copied().min() else {
        return 0;
    };
    let n = full.len() as u128;
    let n_prime = n.min(u128::from(max_full_holders));
    if n_prime == 0 {
        return 0;
    }
    let f_prime = (n_prime - 1) / 3;
    u128::from(q_min)
        .saturating_mul(n)
        .saturating_mul(n_prime - f_prime)
        / n_prime
}

/// What a directory holds in physical bytes: the smallest Full quota (read
/// at the Full floor) times the Full custodians. The draw spreads shares
/// evenly, so the smallest quota fills first.
fn directory_quota(directory: &Directory) -> u128 {
    let full = directory
        .holders()
        .iter()
        .filter(|h| h.class == super::placement::Class::Full)
        .map(|h| h.quota_bytes.max(super::placement::FULL_QUOTA_FLOOR_BYTES));
    let (n, q_min) = full.fold((0u128, u64::MAX), |(n, q), h| (n + 1, q.min(h)));
    if n == 0 {
        0
    } else {
        n.saturating_mul(u128::from(q_min))
    }
}

/// `part` of `whole` in ppm, at most a million; an empty whole is full.
fn share_ppm(part: u128, whole: u128) -> u32 {
    part.saturating_mul(1_000_000)
        .checked_div(whole)
        .map_or(1_000_000, |p| {
            u32::try_from(p.min(1_000_000)).unwrap_or(1_000_000)
        })
}

impl BudRegistry {
    /// The rule-2 numbers `class` is placed by over the current directory.
    fn uneven_for(&self, class: Durability) -> Uneven {
        let full = u32::try_from(self.directory.full_count()).unwrap_or(u32::MAX);
        Uneven::new(full, class, &self.params.placement)
    }

    /// The rule-2 numbers an object of `class` planned at `epoch` is priced
    /// by, `None` before the rule opens.
    #[must_use]
    pub fn plan_uneven(&self, epoch: u64, class: Durability) -> Option<Uneven> {
        self.params
            .custody_rule_2_at(epoch)
            .then(|| self.uneven_for(class))
    }

    /// The rule-2 numbers `record` is placed by, `None` under rule 1.
    fn uneven_of(&self, record: &ObjectRecord) -> Option<Uneven> {
        (record.placement_rule == RULE_2).then(|| self.uneven_for(record.class))
    }

    /// The bytes `record` is billed for on the current directory.
    fn billed(&self, record: &ObjectRecord) -> FeeRecord {
        FeeRecord::from_rule(record, self.uneven_of(record).as_ref())
    }

    /// The custody of a record registered at `epoch`, placed when its seed
    /// epoch comes.
    fn new_custody(&self, record: &ObjectRecord, epoch: u64) -> Custody {
        Custody {
            uneven: self.uneven_of(record),
            ..Custody::new(
                epoch.saturating_add(self.params.placement.seed_lag_epochs),
                self.bounds(),
            )
        }
    }

    fn with_local_indexes(mut self) -> Self {
        self.local = LocalIndexes::rebuild(&self.objects, &self.paid_views);
        self.rebuild_places();
        self
    }

    /// Put an object in the table and in the node-local indexes.
    fn insert_object(&mut self, key: ObjectKey, entry: ObjectEntry) {
        self.take_object(&key);
        self.local.count(&entry);
        self.local.name(key, &entry);
        self.local
            .expiry
            .entry(entry.expires_at)
            .or_default()
            .insert(key);
        if entry.custody.placement.is_none() {
            self.local
                .awaiting_placement
                .entry(entry.custody.due_epoch)
                .or_default()
                .insert(key);
        }
        if entry.custody.uneven.is_none() {
            self.local.places.rule_1.insert(key);
        }
        let placed = entry.custody.placement;
        self.objects.insert(key, entry.into());
        if let Some(p) = placed {
            self.note_placed(&key, p.epoch, p.directory);
        }
        self.open_stream(&key);
    }

    /// Take an object out of the table and every count. What its endowment
    /// did not unlock is the entry's `remaining_balance`.
    fn take_object(&mut self, key: &ObjectKey) -> Option<ObjectEntry> {
        self.close_stream(key);
        let entry = self.objects.remove(key)?;
        self.local.uncount(&entry);
        self.local.unname(key, &entry);
        self.forget_object(key, &entry);
        Some((*entry).clone())
    }

    /// Live object bytes: the sum of `object_len` over live objects.
    #[must_use]
    #[cfg(test)]
    const fn stored_object_bytes(&self) -> u128 {
        self.local.stored_object_bytes
    }

    /// What the current directory can hold, in object bytes, before the
    /// chain's fill share ([`super::params::PlacementParams::capacity_fill_ppm`]).
    #[must_use]
    pub fn capacity_bytes(&self) -> u128 {
        directory_capacity(&self.directory, self.params.placement.max_full_holders)
    }

    /// Whether custody rule 2 is open in the current epoch.
    #[must_use]
    pub const fn custody_rule_2(&self) -> bool {
        self.params.custody_rule_2_at(self.epoch)
    }

    /// `bytes` cut to the chain's fill share.
    fn fillable(&self, bytes: u128) -> u128 {
        bytes.saturating_mul(u128::from(self.params.placement.capacity_fill_ppm)) / 1_000_000
    }

    /// Physical bytes Full holders still take under rule 2: the filled
    /// share of the quotas minus what live objects are billed for.
    fn physical_left(&self) -> u128 {
        self.fillable(directory_quota(&self.directory))
            .saturating_sub(self.local.physical_bytes)
            .saturating_sub(self.held_by_tickets())
    }

    /// The fee schedule of the epoch: under rule 2 its price follows how
    /// full the network was when the epoch opened, so every transaction of
    /// the epoch is quoted and charged alike.
    #[must_use]
    pub fn fees_now(&self) -> super::fees::FeeParams {
        let mut fees = self.params.fee_schedule();
        fees.price_per_gib_year =
            super::fees::effective_price(&self.params, self.price_fullness_ppm());
        fees
    }

    /// The fullness the epoch is priced by, in ppm; zero before rule 2.
    #[must_use]
    const fn price_fullness_ppm(&self) -> u32 {
        if self.custody_rule_2() {
            self.book.filled_ppm
        } else {
            0
        }
    }

    /// Fix the epoch's price. A network without holders takes nothing, so it
    /// has no fullness to price.
    fn price_epoch(&mut self) {
        self.book.filled_ppm = if self.custody_rule_2() && self.directory.full_count() > 0 {
            self.utilization_ppm()
        } else {
            0
        };
    }

    /// How full the network is, in ppm: under rule 2 what objects take of
    /// the bytes Full holders offer, before it of what it admits.
    #[must_use]
    pub fn utilization_ppm(&self) -> u32 {
        if self.custody_rule_2() {
            share_ppm(
                self.local
                    .physical_bytes
                    .saturating_add(self.held_by_tickets()),
                directory_quota(&self.directory),
            )
        } else {
            share_ppm(
                self.local.stored_object_bytes,
                self.fillable(self.capacity_bytes()),
            )
        }
    }

    test_visible! {
        /// Object bytes the network still admits: the filled share of the
        /// capacity minus what live objects take, zero when full. Under rule
        /// 2 the count is physical, so this is what is left at the strongest
        /// class's redundancy of a full segment.
        #[must_use]
        fn capacity_left(&self) -> u64 {
            let left = if self.custody_rule_2() {
                let k = super::limits::Profile::P0.k_max;
                self.physical_left()
                    .saturating_mul(u128::from(k))
                    / u128::from(self.uneven_for(Durability::Kale).symbols(k).max(1))
            } else {
                self.fillable(self.capacity_bytes())
                    .saturating_sub(self.local.stored_object_bytes)
            };
            u64::try_from(left).unwrap_or(u64::MAX)
        }
    }

    /// The rules a public network adds at its storage door, checked before
    /// any state changes: the record carries, field by field, the registered
    /// profile its id names; the lifetime reaches the chain's floor; and the
    /// network has room for the object. Unit tests keep small profiles and
    /// short lifetimes by not calling this.
    ///
    /// # Errors
    ///
    /// [`RegistryError::ForeignProfile`], [`RegistryError::LifetimeTooShort`]
    /// or [`RegistryError::CapacityExceeded`].
    pub fn check_public_registration(
        &self,
        record: &ObjectRecord,
        lifetime_epochs: u64,
    ) -> Result<(), RegistryError> {
        if super::limits::Profile::by_id(record.profile.id) != Some(record.profile) {
            return Err(RegistryError::ForeignProfile);
        }
        let min_epochs = self.params.min_lifetime_epochs();
        if lifetime_epochs < min_epochs {
            return Err(RegistryError::LifetimeTooShort { min_epochs });
        }
        self.check_capacity(record)
    }

    /// Whether the network has room for `record`.
    ///
    /// # Errors
    ///
    /// [`RegistryError::CapacityExceeded`] when it does not.
    pub fn check_capacity(&self, record: &ObjectRecord) -> Result<(), RegistryError> {
        let capacity_left = self.capacity_left();
        let full = if self.custody_rule_2() {
            u128::from(self.billed(record).user_physical_bytes) > self.physical_left()
        } else {
            record.object_len > capacity_left
        };
        if full {
            return Err(RegistryError::CapacityExceeded { capacity_left });
        }
        Ok(())
    }

    /// A live object.
    #[must_use]
    pub fn object(&self, key: &ObjectKey) -> Option<&ObjectEntry> {
        self.objects.get(key).map(|o| &**o)
    }

    /// Whether `nft` authorizes reads of `object`, accounting for finalized and
    /// pending `ReplaceObject` redirects (`old -> new` moves
    /// `nfts[nft]` at proposal time while `old` stays live until `new` ACKs).
    #[must_use]
    pub fn nft_matches_object(&self, nft: &NftId, object: &ObjectKey) -> bool {
        let Some((bound_key, _)) = self.nfts.get(nft).copied() else {
            return false;
        };
        if bound_key == *object {
            return true;
        }
        let Some((resolved_key, _)) = self.resolve_live_object(object) else {
            return false;
        };
        if bound_key == resolved_key {
            return true;
        }
        // During a pending (unfinalized) replacement `old -> new`,
        // `replace_object` moves `nfts[nft]` to `new` immediately while `old`
        // remains live until `new` is ACKed. Walk pending replacement targets
        // so NFT holders keep read access throughout the handover window.
        let mut cur = resolved_key;
        let mut seen = BTreeSet::new();
        for _ in 0..16 {
            if !seen.insert(cur) {
                break;
            }
            let Some(rep) = self.replacements.get(&cur) else {
                break;
            };
            if rep.new == bound_key {
                return true;
            }
            cur = rep.new;
        }
        false
    }

    /// Look up the `(object_key, holder_address)` binding for a bound `NftId`.
    #[must_use]
    pub fn nft_binding(&self, nft: &NftId) -> Option<(ObjectKey, Address)> {
        self.nfts.get(nft).copied()
    }

    /// Whether `key` was deleted, and when.
    #[must_use]
    pub fn tombstone(&self, key: &ObjectKey) -> Option<u64> {
        self.tombstones.get(key).map(|t| t.epoch)
    }

    /// The tombstone of `key`: why and when it was retired.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn tombstone_record(&self, key: &ObjectKey) -> Option<Tombstone> {
        self.tombstones.get(key).copied()
    }

    /// Whether governance took the public content `digest` down.
    #[must_use]
    pub fn is_taken_down(&self, digest: &[u8; 32]) -> bool {
        self.takedowns.contains(digest)
    }

    /// Whether `key` was taken down and waits for its dependents to go.
    #[must_use]
    pub fn is_retiring(&self, key: &ObjectKey) -> bool {
        self.retiring.contains(key)
    }

    /// A retiring base's state.
    #[must_use]
    pub fn retirement(&self, key: &ObjectKey) -> Option<&Retirement> {
        self.retirements.get(key)
    }

    /// How many derivatives stand on `key`.
    #[must_use]
    pub fn dependents(&self, key: &ObjectKey) -> usize {
        self.base_deps.get(key).map_or(0, BTreeSet::len)
    }

    /// The derivatives standing on `key`, in key order.
    #[must_use]
    pub fn dependents_of(&self, key: &ObjectKey) -> Vec<ObjectKey> {
        self.base_deps
            .get(key)
            .map_or_else(Vec::new, |d| d.iter().copied().collect())
    }

    /// The epochs whose start roots open retirements check inclusions
    /// against.
    #[must_use]
    pub fn checkpoint_epochs(&self) -> Vec<u64> {
        self.epoch_roots.keys().copied().collect()
    }

    /// Whether `nft` is `Burning`: its base retires, so it neither moves nor
    /// shows, and it is deleted when the retirement completes.
    #[must_use]
    pub fn is_burning(&self, nft: &NftId) -> bool {
        self.retirements
            .values()
            .any(|r| r.burning.is_some_and(|(n, _)| n == *nft))
    }

    /// Whether a retirement has run past its deadline: its work goes first,
    /// and the base stays, since data others stand on is never deleted.
    #[must_use]
    pub fn retire_overdue(&self, key: &ObjectKey, epoch: u64) -> bool {
        self.retirements
            .get(key)
            .is_some_and(|r| epoch > r.began_at.saturating_add(self.epochs_per_day()))
    }

    /// The live public object an Embedded Link names. Objects are kept in
    /// commitment order, so the link's 96-bit prefix is a range of that
    /// index; sealed objects have no preview and are never answered.
    #[must_use]
    pub fn resolve_link(&self, link: &super::embed::EmbeddedLink) -> Option<ObjectKey> {
        let (mut lo, mut hi) = ([0u8; 32], [0xFFu8; 32]);
        for ((l, h), p) in lo.iter_mut().zip(hi.iter_mut()).zip(link.prefix()) {
            *l = *p;
            *h = *p;
        }
        let first = lo;
        let mut named = self.objects.iter_from(&first);
        named
            .by_ref()
            .take_while(|(key, _)| **key <= hi)
            .find(|(key, e)| {
                link.names(key)
                    && e.custody_confirmed
                    && e.record.content_id.kind == ContentIdKind::Public
                    && !self.takedowns.contains(&e.record.content_id.digest)
            })
            .map(|(key, _)| *key)
    }

    /// `bud_storageFindBase`: the objects that may serve as a base and share
    /// at least one super-feature with `sketch`, most shared first. Only
    /// public, standalone, live objects that accept dependents and have
    /// room for one are answered, so sealed content never is.
    #[must_use]
    pub fn find_base(&self, sketch: &Sketch) -> Vec<(ObjectKey, usize)> {
        self.sketch_index
            .find(sketch)
            .into_iter()
            .filter(|(key, _)| {
                self.objects.get(key).is_some_and(|e| {
                    e.custody_confirmed
                        && e.record.content_id.kind == ContentIdKind::Public
                        && e.record.reference.base.is_none()
                        && !e.record.reference.no_base
                        && !self.takedowns.contains(&e.record.content_id.digest)
                }) && !self.retiring.contains(key)
                    && self.replacements.get(key).is_none_or(|r| r.finalized)
                    && self.base_deps.get(key).map_or(0, BTreeSet::len) < self.dependents_cap()
            })
            .take(FIND_BASE_LIMIT)
            .collect()
    }

    /// The worker that rebases `dependent`, `elapsed_blocks` after its base's
    /// successor was drawn: the repair ranking over the dependent's Full
    /// holders, handing over every 20 blocks.
    #[must_use]
    pub fn retire_worker(&self, dependent: &ObjectKey, elapsed_blocks: u64) -> Option<Address> {
        let entry = self.objects.get(dependent)?;
        let view = self.view(entry)?;
        let holders: Vec<Address> = view
            .first_holders()
            .into_iter()
            .filter(|h| {
                view.directory
                    .get_custodian(h)
                    .is_some_and(|c| c.class == Class::Full)
                    && !matches!(
                        entry.custody.flags.get(h),
                        Some(HolderFlag::Lost { .. } | HolderFlag::Gone { .. })
                    )
            })
            .collect();
        super::reference::retire_worker(dependent, &holders, elapsed_blocks)
    }

    /// The NFTs a retirement moves: every reference now on a settled
    /// rebase's new object, a succession for the drawn successor's and a
    /// rebind for the rest.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Retire`] when `object` is not retiring.
    pub fn retire_moves(&self, object: &ObjectKey) -> Result<Vec<RetireMove>, RegistryError> {
        let ret = self
            .retirements
            .get(object)
            .ok_or(RegistryError::Retire("not retiring"))?;
        let successor = ret.successor.map(|(s, _)| s);
        let mut moves = Vec::new();
        for rb in &ret.rebases {
            let (Some(epoch), Some(entry)) = (rb.settled_at, self.objects.get(&rb.new)) else {
                continue;
            };
            let kind = if Some(rb.old) == successor {
                TransitionKind::Succession
            } else {
                TransitionKind::Rebind
            };
            for nft in &entry.references {
                if let Some((_, holder)) = self.nfts.get(nft) {
                    moves.push(RetireMove {
                        nft: *nft,
                        holder: *holder,
                        old: rb.old,
                        new: rb.new,
                        kind,
                        epoch,
                    });
                }
            }
        }
        Ok(moves)
    }

    /// `CompleteRetire`: once no dependent stands on `object`, every rebase
    /// is final behind a later checkpoint, and each moved NFT's lineage
    /// checks (its chain to the head the NFT record will hold, the old and
    /// new records against checkpoint roots, the zkVM proof recorded), the
    /// base's shares are released, it is deleted, and only now its burning
    /// NFT goes. Returns that NFT and its holder.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Retire`] for a step that does not apply yet, and
    /// [`RegistryError::BadLineage`] for a chain that does not prove its
    /// head.
    pub fn complete_retire(
        &mut self,
        object: &ObjectKey,
        evidence: &[LineageEvidence],
        epoch: u64,
    ) -> Result<Option<(NftId, Address)>, RegistryError> {
        let ret = self
            .retirements
            .get(object)
            .cloned()
            .ok_or(RegistryError::Retire("not retiring"))?;
        if ret.kind == TombstoneKind::Takedown {
            return Err(RegistryError::Retire(
                "a takedown completes when its last dependent is gone",
            ));
        }
        if ret.mode == RetireMode::Handover {
            return Err(RegistryError::Retire("a handover completes at its draw"));
        }
        if self.has_dependents(object) {
            return Err(RegistryError::Retire("dependents still stand on the base"));
        }
        let mut last_settled = None;
        for rb in &ret.rebases {
            if self.replacements.contains_key(&rb.old) || self.objects.contains_key(&rb.new) {
                let settled = rb
                    .settled_at
                    .ok_or(RegistryError::Retire("a rebase is not final"))?;
                last_settled = Some(last_settled.map_or(settled, |l: u64| l.max(settled)));
            }
        }
        if last_settled.is_some_and(|l| epoch <= l) {
            return Err(RegistryError::Retire(
                "the last rebase is not behind a checkpoint yet",
            ));
        }
        for mv in self.retire_moves(object)? {
            let ev = evidence
                .iter()
                .find(|e| e.nft == mv.nft)
                .ok_or(RegistryError::Retire("a moved NFT carries no lineage"))?;
            self.check_lineage(ev, &mv)?;
        }
        self.retirements.remove(object);
        self.retiring.remove(object);
        if let Some((nft, _)) = ret.burning {
            self.nfts.remove(&nft);
            if let Some(entry) = self.objects.get_mut(object) {
                entry.references.remove(&nft);
            }
        }
        self.delete(object, epoch, ret.kind);
        Ok(ret.burning)
    }

    fn check_lineage(&self, ev: &LineageEvidence, mv: &RetireMove) -> Result<(), RegistryError> {
        super::lineage::verify_chain(&ev.links, &ev.head).map_err(RegistryError::BadLineage)?;
        let last = ev
            .links
            .last()
            .ok_or(RegistryError::BadLineage(LineageError::Empty))?;
        if last.kind != mv.kind
            || last.old_object != mv.old
            || last.new_object != mv.new
            || last.epoch != mv.epoch
        {
            return Err(RegistryError::Retire(
                "the lineage's last link is not the move",
            ));
        }
        for (proven, object) in [(&ev.old_inclusion, mv.old), (&ev.new_inclusion, mv.new)] {
            let (at, inclusion) = proven;
            let root = self
                .epoch_roots
                .get(at)
                .ok_or(RegistryError::Retire("no checkpoint root at that epoch"))?;
            if inclusion.key != object
                || inclusion.record.content_id != last.content_id
                || !inclusion.verify(root)
            {
                return Err(RegistryError::Retire("a record inclusion does not hold"));
            }
        }
        let proof = self
            .objects
            .get(&ev.proof_object)
            .ok_or(RegistryError::Retire("the lineage proof is not recorded"))?;
        if proof.record.content_id.kind != ContentIdKind::Public {
            return Err(RegistryError::Retire("the lineage proof is not public"));
        }
        Ok(())
    }

    /// Sizes of the sets that retire records: tombstones, revoked grants
    /// and declines. Each is bounded by its retention time.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn retired_set_sizes(&self) -> (usize, usize, usize) {
        (
            self.tombstones.len(),
            self.revoked_grants.len(),
            self.declines.len(),
        )
    }

    /// Iterate tombstoned object keys so node-local symbol caches can purge
    /// deleted payloads even after a restart.
    pub fn tombstone_keys(&self) -> impl Iterator<Item = &ObjectKey> {
        self.tombstones.keys()
    }

    /// `RegisterObject`: store a record and its fee. The transaction carries
    /// no placement: the chain draws it by rule at the start of epoch
    /// `epoch + seed_lag_epochs`, from that epoch's seed, so the uploader
    /// cannot know its holders while it chooses content or salt. Public
    /// content already held under the same record is deduplicated.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] for a codec that is not open, a malformed record, a
    /// committed space smaller than the repair space, fewer Full custodians
    /// than the fault base needs, a zero or overflowing lifetime, or a
    /// tombstoned commitment.
    pub fn register_object(
        &mut self,
        owner: Address,
        record: ObjectRecord,
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<Registered, RegistryError> {
        // An object must be able to produce its content again on the
        // viewer's device. Its codec must be registered, open in the codec
        // crate and open at testnet; anything else is refused here.
        if !super::bof1::codec_is_registered(record.codec)
            || !bud_codec::is_open(record.codec)
            || !super::bof1::codec_is_open_on_testnet(record.codec)
        {
            return Err(RegistryError::CodecNotOpen(record.codec));
        }
        if record.codec == bud_codec::QRV {
            return Err(RegistryError::BadRecord(
                "a QR video registers through RegisterFilm",
            ));
        }
        check_record(&record, &self.params, epoch)?;
        if record.reference.map.is_some() {
            return Err(RegistryError::BadBase(
                "a map registers through RegisterMap",
            ));
        }
        self.check_holders()?;
        if lifetime_epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        let expires_at = epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        let raw_key = record.commitment;
        let public = record.content_id.kind == ContentIdKind::Public;
        // A deletion or an expiry does not keep the content out: anyone may
        // upload it again. Only a governance takedown does, by content id.
        if public && self.takedowns.contains(&record.content_id.digest) {
            return Err(RegistryError::TakenDown);
        }
        if self.is_taken_down_key(&raw_key) {
            return Err(RegistryError::Tombstoned);
        }
        if public {
            // Reader-verified selection over the candidate row: dedup binds
            // to the whole record - commitment and segments root included -
            // so neither a squatter who confirmed custody of different bytes
            // nor an uploader who poisoned its repair space can absorb the
            // true copy's registration.
            for existing in self.public_index.candidates(&record.content_id.digest) {
                if self
                    .objects
                    .get(existing)
                    .is_some_and(|entry| entry.custody_stands() && entry.record == record)
                {
                    return Ok(Registered::Deduplicated(*existing));
                }
            }
        }
        // Prevent commitment squatting: if another party holds an unconfirmed
        // entry (or a sealed object) at `raw_key`, admit this claimant under an
        // owner-scoped object key so a front-runner without the actual content
        // cannot block the legitimate uploader or hijack custody.
        let key = if let Some(entry) = self.objects.get(&raw_key) {
            if entry.record.content_id.kind == ContentIdKind::Public
                && entry.custody_stands()
                && entry.record == record
            {
                return Ok(Registered::Deduplicated(raw_key));
            }
            if entry.owner == owner {
                refuse_other_class(&entry.record, &record)?;
                if entry.record.content_id.kind == ContentIdKind::Public {
                    return Err(RegistryError::BadRecord("awaiting custody confirmation"));
                }
                return Ok(Registered::Deduplicated(raw_key));
            }
            let scoped = Self::claimant_scoped_key(&raw_key, &owner);
            if self.is_taken_down_key(&scoped) {
                return Err(RegistryError::Tombstoned);
            }
            if self.replacements.contains_key(&scoped) {
                return Err(RegistryError::BadRecord("commitment was already replaced"));
            }
            if let Some(own_entry) = self.objects.get(&scoped) {
                refuse_other_class(&own_entry.record, &record)?;
                if own_entry.record.content_id.kind == ContentIdKind::Public {
                    if own_entry.custody_stands() {
                        return Ok(Registered::Deduplicated(scoped));
                    }
                    return Err(RegistryError::BadRecord("awaiting custody confirmation"));
                }
                return Ok(Registered::Deduplicated(scoped));
            }
            scoped
        } else if self.replacements.contains_key(&raw_key) {
            return Err(RegistryError::BadRecord("commitment was already replaced"));
        } else {
            raw_key
        };
        let base = record.reference.base;
        if let Some(base) = &base {
            self.check_base(&owner, &record, base, false)?;
        }
        let fee_record = self.billed(&record);
        let initial_fee = storage_fee_for_epochs(
            fee_record.user_physical_bytes,
            lifetime_epochs,
            &self.fees_now(),
        )
        .map_err(fee_error)?;
        // The base extension is priced before anything changes, so an
        // overflow there refuses the whole registration.
        if let Some(base) = &base {
            self.base_extension_fee(base, expires_at)?;
        }
        let endowment = ObjectEndowment::new(fee_record, self.split_fee(initial_fee));
        let custody = self.new_custody(&record, epoch);
        self.tombstones.remove(&key);
        self.insert_object(
            key,
            ObjectEntry {
                record,
                owner,
                references: BTreeSet::new(),
                expires_at,
                custody,
                endowment,
                custody_confirmed: false,
            },
        );
        // The gate writes the dependency edge itself, and the base lives at
        // least as long as the derivative.
        if let Some(base) = base {
            self.base_deps.entry(base).or_default().insert(key);
            self.bond_base_lifetime(&base, expires_at);
        }
        if let Some(entry) = self.objects.get(&key) {
            index_entry(&mut self.sketch_index, &key, entry);
        }
        Ok(Registered::New(key))
    }

    /// Whether `base` may carry `record` as a derivative: it exists, stands
    /// alone, accepts dependents and has room for one more, is not retiring
    /// or being replaced away, and is live (custody confirmed; a rebase may
    /// also name a successor still being placed). A public derivative
    /// stands on public content of anyone; a sealed one only on its owner's
    /// own sealed content.
    fn check_base(
        &self,
        owner: &Address,
        record: &ObjectRecord,
        base: &ObjectKey,
        rebase: bool,
    ) -> Result<(), RegistryError> {
        let entry = self
            .objects
            .get(base)
            .ok_or(RegistryError::BadBase("unknown base"))?;
        if self.retiring.contains(base) {
            return Err(RegistryError::BadBase("the base is retiring"));
        }
        if entry.record.reference.base.is_some() {
            return Err(RegistryError::BadBase("a base stands alone"));
        }
        if entry.record.reference.no_base {
            return Err(RegistryError::BadBase("the base refuses dependents"));
        }
        if self.maps.contains_key(base) {
            return Err(RegistryError::BadBase("a map is not a delta base"));
        }
        // A delta copies byte ranges, and a node may have to check it.
        if entry.record.codec == bud_codec::QRV {
            return Err(RegistryError::BadBase("a QR video is not a delta base"));
        }
        if self.shelf.volumes.contains_key(base) {
            return Err(RegistryError::BadBase("a volume is not a base"));
        }
        self.refuse_parity(base)?;
        if self.base_deps.get(base).map_or(0, BTreeSet::len) >= self.dependents_cap() {
            return Err(RegistryError::BadBase("the base has its most dependents"));
        }
        let public = record.content_id.kind == ContentIdKind::Public;
        if public != (entry.record.content_id.kind == ContentIdKind::Public) {
            return Err(RegistryError::BadBase(
                "a base and its derivative share their visibility",
            ));
        }
        if !public && !check_same_owner_dependency(owner, &entry.owner) {
            return Err(RegistryError::CrossOwnerDependency);
        }
        if self.replacements.get(base).is_some_and(|r| !r.finalized) {
            return Err(RegistryError::BadBase("the base is being replaced"));
        }
        let being_placed = self
            .replacements
            .values()
            .any(|r| r.new == *base && !r.finalized);
        if !(entry.custody_confirmed || (rebase && being_placed)) {
            return Err(RegistryError::BadBase("the base is not live"));
        }
        Ok(())
    }

    /// A base outlives its derivatives: a derivative paid past its base
    /// extends the base to its own end, the extension paid with the
    /// derivative's registration ([`Self::base_bond_fee`]).
    fn bond_base_lifetime(&mut self, base: &ObjectKey, expires_at: u64) {
        let fees = self.fees_now();
        let Some(entry) = self.objects.get(base) else {
            return;
        };
        let extra = expires_at.saturating_sub(entry.expires_at);
        if extra == 0 {
            return;
        }
        let bytes = entry.endowment.fee_record.user_physical_bytes;
        let fee = if bytes > 0 {
            renewal_fee_epochs(bytes, extra, &fees).unwrap_or(0)
        } else {
            0
        };
        let paid = self.split_fee(fee);
        self.close_stream(base);
        if let Some(entry) = self.objects.get_mut(base) {
            entry.endowment.deposit(paid);
            entry.expires_at = expires_at;
            self.local
                .expiry
                .entry(expires_at)
                .or_default()
                .insert(*base);
        }
        self.open_stream(base);
        if let Some(parity) = self.outer(base).map(|o| o.object) {
            self.bond_base_lifetime(&parity, expires_at);
        }
    }

    /// What extending `base` to `expires_at` costs at the base's renewal
    /// price: zero when the base already lives that long.
    ///
    /// # Errors
    ///
    /// [`RegistryError::FeeOverflow`] when the price does not fit.
    fn base_extension_fee(&self, base: &ObjectKey, expires_at: u64) -> Result<u64, RegistryError> {
        let Some(entry) = self.objects.get(base) else {
            return Ok(0);
        };
        let extra = expires_at.saturating_sub(entry.expires_at);
        let bytes = entry.endowment.fee_record.user_physical_bytes;
        if extra == 0 || bytes == 0 {
            return Ok(0);
        }
        // Its parity lives as long as it does.
        let parity = match self.outer(base) {
            Some(outer) => self.base_extension_fee(&outer.object, expires_at)?,
            None => 0,
        };
        renewal_fee_epochs(bytes, extra, &self.fees_now())
            .map_err(fee_error)?
            .checked_add(parity)
            .ok_or(RegistryError::FeeOverflow)
    }

    /// What extending `record`'s base to the derivative's end costs, at the
    /// base's renewal price: zero without a base or when the base already
    /// outlives it.
    fn base_bond_fee(
        &self,
        record: &ObjectRecord,
        lifetime_epochs: u64,
    ) -> Result<u64, RegistryError> {
        let Some(base) = record.reference.base else {
            return Ok(0);
        };
        let expires_at = self
            .epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        self.base_extension_fee(&base, expires_at)
    }

    fn is_taken_down_key(&self, key: &ObjectKey) -> bool {
        self.tombstones
            .get(key)
            .is_some_and(|t| t.kind == TombstoneKind::Takedown)
    }

    /// The storage fee a registration of `record` for `lifetime_epochs` costs
    /// on this chain: the rule's widest Full base, priced by the chain's fee
    /// schedule, plus extending its base to the new end.
    ///
    /// # Errors
    ///
    /// [`RegistryError::FeeOverflow`] or [`RegistryError::LifetimeOverflow`]
    /// when the price or the end does not fit; never a silent zero.
    pub fn registration_fee(
        &self,
        record: &ObjectRecord,
        lifetime_epochs: u64,
    ) -> Result<u64, RegistryError> {
        if lifetime_epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        storage_fee_for_epochs(
            self.billed(record).user_physical_bytes,
            lifetime_epochs,
            &self.fees_now(),
        )
        .map_err(fee_error)?
        .checked_add(self.base_bond_fee(record, lifetime_epochs)?)
        .ok_or(RegistryError::FeeOverflow)
    }

    /// What `RenewObject` of `key` by `extra_epochs` costs: the object's own
    /// renewal plus extending each base it stands on to the new end. The
    /// registry and the executor both read this one function.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], [`RegistryError::BadLifetime`] for
    /// zero, [`RegistryError::LifetimeOverflow`] or
    /// [`RegistryError::FeeOverflow`].
    pub fn renewal_fee(&self, key: &ObjectKey, extra_epochs: u64) -> Result<u64, RegistryError> {
        if extra_epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        self.refuse_parity(key)?;
        let (target_key, obj) = self
            .resolve_renewal_target(key)
            .ok_or(RegistryError::UnknownObject)?;
        let new_expires = obj
            .expires_at
            .checked_add(extra_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        let own = if obj.endowment.fee_record.user_physical_bytes > 0 {
            renewal_fee_epochs(
                obj.endowment.fee_record.user_physical_bytes,
                extra_epochs,
                &self.fees_now(),
            )
            .map_err(fee_error)?
        } else {
            0
        };
        let mut total = own;
        for base in self.bases_of(&target_key) {
            // A base that is a map is renewed on its own, from the inside
            // out: it must already outlive the renewed map.
            if self.is_map(&base)
                && self
                    .objects
                    .get(&base)
                    .is_none_or(|b| b.expires_at < new_expires)
            {
                return Err(RegistryError::BadBase("a map base ends before the map"));
            }
        }
        total = total
            .checked_add(self.extensions_fee(&self.bases_of(&target_key), new_expires)?)
            .ok_or(RegistryError::FeeOverflow)?;
        if let Some(outer) = self.outer(&target_key) {
            total = total
                .checked_add(self.base_extension_fee(&outer.object, new_expires)?)
                .ok_or(RegistryError::FeeOverflow)?;
        }
        Ok(total)
    }

    /// The bases `key` stands on, in order: a derivative's one base, or a
    /// map's bases.
    fn bases_of(&self, key: &ObjectKey) -> Vec<ObjectKey> {
        if let Some(map) = self.maps.get(key) {
            return map.bases.clone();
        }
        self.objects
            .get(key)
            .and_then(|o| o.record.reference.base)
            .into_iter()
            .collect()
    }

    /// The canonical plan for storing an object of `object_len` bytes for
    /// `lifetime_epochs`, asked at `epoch`: the layout, the fault base the
    /// current directory gives, the epoch whose seed draws the placement and
    /// the storage fee. With `delta_len`, the same for the object stored as a
    /// derivative of a base (its delta object), so a client picks the cheaper.
    /// `class` is the durability class priced; every class but the strongest
    /// needs custody rule 2.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadRecord`] for a length no segmentation holds or a
    /// zero lifetime.
    pub fn storage_plan(
        &self,
        object_len: u64,
        lifetime_epochs: u64,
        epoch: u64,
        delta_len: Option<u64>,
        class: Durability,
    ) -> Result<StoragePlan, RegistryError> {
        let profile = super::limits::Profile::P0;
        if lifetime_epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        let uneven = self
            .params
            .custody_rule_2_at(epoch)
            .then(|| self.uneven_for(class));
        if uneven.is_none() && class != Durability::Kale {
            return Err(RegistryError::BadPlacement(
                "durability classes open with custody rule 2",
            ));
        }
        let price = |len: u64, uneven: Option<&Uneven>| -> Result<(u64, u64), RegistryError> {
            let physical = FeeRecord::from_layout(len, &profile, uneven).user_physical_bytes;
            let fee = storage_fee_for_epochs(physical, lifetime_epochs, &self.fees_now())
                .map_err(fee_error)?;
            Ok((physical, fee))
        };
        let quote = |len: u64| -> Result<PlanQuote, RegistryError> {
            let seg = Segmentation::new(len, &profile).ok_or(RegistryError::BadRecord(
                "no segmentation holds this length",
            ))?;
            let max_k = seg.widest_source_symbols();
            let (user_physical_bytes, fee_atoms) = price(len, uneven.as_ref())?;
            Ok(PlanQuote {
                object_len: len,
                segments: seg.count(),
                max_source_symbols: u32::try_from(max_k).unwrap_or(u32::MAX),
                user_physical_bytes,
                fee_atoms,
            })
        };
        let standalone = quote(object_len)?;
        let derivative = delta_len.map(quote).transpose()?;
        let full = u32::try_from(self.directory.full_count()).unwrap_or(u32::MAX);
        let needed = self.params.placement.min_full_holders.max(4);
        let k = standalone.max_source_symbols;
        let (fault_tolerance, symbols_per_holder) = match &uneven {
            Some(u) => {
                let shares = super::placement::uneven_shares(u.full, k, u.faults);
                (u.faults, shares.each + u32::from(shares.one_more > 0))
            }
            None => super::placement::fault_base(full, k),
        };
        let classes = if uneven.is_some() {
            let one = |class: Durability| -> Result<ClassQuote, RegistryError> {
                let u = self.uneven_for(class);
                let (user_physical_bytes, fee_atoms) = price(object_len, Some(&u))?;
                Ok(ClassQuote {
                    class,
                    fault_tolerance: u.faults,
                    user_physical_bytes,
                    fee_atoms,
                })
            };
            let [a, b, c] = Durability::ALL;
            Some([one(a)?, one(b)?, one(c)?])
        } else {
            None
        };
        let space = super::pipeline::SpacePlan::of(&profile, &self.params, epoch, class)
            .map_err(|_| RegistryError::BadRecord("repair space above the ceiling"))?;
        let now = self.fees_now().price_per_gib_year;
        Ok(StoragePlan {
            standalone,
            derivative,
            full_holders: full,
            needed_holders: needed,
            registrable: full >= needed,
            fault_tolerance,
            symbols_per_holder,
            placement_epoch: epoch.saturating_add(self.params.placement.seed_lag_epochs),
            lifetime_epochs,
            symbols_per_segment: space.full,
            epoch,
            epochs_per_day: self.params.epochs_per_day(),
            max_object_bytes: self.params.limits.max_object_bytes,
            min_lifetime_epochs: self.params.min_lifetime_epochs(),
            capacity_left_bytes: self.capacity_left(),
            reference_share_ppm: self.params.fees.reference_share_ppm,
            epoch_secs: self.params.epoch_secs,
            limits: self.params.limits,
            named: space.named,
            refs: self.params.refs,
            placement_rule: space.rule,
            class,
            placement: self.params.placement,
            classes,
            utilization_ppm: self.utilization_ppm(),
            price_fullness_ppm: self.price_fullness_ppm(),
            price_per_gib_year: now,
            price_x100: u64::try_from(
                u128::from(now) * 100 / u128::from(self.params.fees.price_per_gib_year.max(1)),
            )
            .unwrap_or(u64::MAX),
            mobile_bytes: u64::try_from(self.local.mobile_bytes).unwrap_or(u64::MAX),
            composite: None,
            map_fees: None,
        })
    }

    /// Refuse a registration while the directory has fewer Full custodians
    /// than the fault base needs.
    fn check_holders(&self) -> Result<(), RegistryError> {
        let full = u32::try_from(self.directory.full_count()).unwrap_or(u32::MAX);
        let needed = self.params.placement.min_full_holders.max(4);
        if full < needed {
            return Err(RegistryError::NotEnoughHolders { full, needed });
        }
        Ok(())
    }

    /// The chain's B.U.D. parameters.
    #[must_use]
    pub const fn params(&self) -> &BudParams {
        &self.params
    }

    /// Install the chain's B.U.D. parameters (genesis, or a passed proposal).
    ///
    /// The objects registered so far keep the placement bounds they were
    /// registered under.
    pub fn set_params(&mut self, params: BudParams) {
        let of = |p: &BudParams| (p.placement.max_full_holders, p.placement.max_mobile_holders);
        if self.objects.is_empty() {
            self.past_bounds.clear();
        } else if of(&params) != of(&self.params) {
            self.past_bounds.push(of(&self.params));
        }
        self.params = params;
    }

    /// The bounds an object registered now is placed under.
    fn bounds(&self) -> u32 {
        u32::try_from(self.past_bounds.len()).unwrap_or(u32::MAX)
    }

    /// The rule `obj` is placed by: its own bounds over its committed space.
    /// The fewest Full holders is a condition of the draw and not of the
    /// result, so a later decision on it does not take back a placement.
    fn rule_of(&self, obj: &ObjectEntry) -> Rule {
        let mut placement = self.params.placement;
        placement.min_full_holders = 0;
        let past = usize::try_from(obj.custody.bounds)
            .ok()
            .and_then(|at| self.past_bounds.get(at));
        if let Some((full, mobile)) = past {
            placement.max_full_holders = *full;
            placement.max_mobile_holders = *mobile;
        }
        Rule::new(&placement, obj.record.symbols_per_segment)
    }

    /// The custodian directory of the current epoch.
    #[must_use]
    pub const fn directory(&self) -> &Directory {
        &self.directory
    }

    /// Install the custodian directory (genesis, and the epoch step).
    pub fn set_directory(&mut self, directory: Directory) {
        self.directory = directory;
    }

    /// The current epoch's challenge seed: the seed audits and reclaim
    /// challenges are drawn from.
    #[must_use]
    pub const fn epoch_seed(&self) -> [u8; 32] {
        self.epoch_seed
    }

    /// The current epoch's HCLE seed: the seed placement, renewal holders,
    /// successors and board members are drawn from.
    #[must_use]
    pub const fn selection_seed(&self) -> [u8; 32] {
        self.selection_seed
    }

    /// The current epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The view that expands `obj`'s custody into shares, once it is placed.
    fn view<'a>(&'a self, obj: &'a ObjectEntry) -> Option<View<'a>> {
        let placement = obj.custody.placement?;
        let directory = self.snapshots.get(&placement.directory)?;
        Some(View {
            record: &obj.record,
            custody: &obj.custody,
            directory,
            rule: self.rule_of(obj),
            lost_holders: &self.book.lost,
        })
    }

    test_visible! {
        /// Every live share of `key` by segment, and the renewals still waiting
        /// for their new holder: what an uploader or a repairer sends where.
        #[must_use]
        fn shares_of(&self, key: &ObjectKey) -> Vec<LiveShare> {
            let Some(obj) = self.objects.get(key) else {
                return Vec::new();
            };
            let Some(view) = self.view(obj) else {
                return Vec::new();
            };
            let mut out: Vec<LiveShare> = (0..view.segments())
                .flat_map(|segment| view.live_shares(segment))
                .collect();
            for (i, r) in obj.custody.renewals.iter().enumerate() {
                if !r.acked {
                    out.push(LiveShare {
                        segment: r.segment,
                        share: r.share,
                        renewal: Some(i),
                        acked: false,
                    });
                }
            }
            out
        }
    }

    /// The live shares `holder` keeps of `key`, and the renewals assigned to it.
    #[must_use]
    pub fn holder_shares(&self, key: &ObjectKey, holder: &Address) -> Vec<LiveShare> {
        self.shares_of(key)
            .into_iter()
            .filter(|s| s.share.validator == *holder)
            .collect()
    }

    /// The replacement of `old`, if one was proposed.
    #[must_use]
    pub fn replacement(&self, old: &ObjectKey) -> Option<&Replacement> {
        self.replacements.get(old)
    }

    /// Deterministic owner-scoped object key used when deduplicating/isolating
    /// a claimant registration under a contested raw commitment. An uploader
    /// computes it to find where its own registration stands.
    #[must_use]
    pub fn claimant_scoped_key(raw_key: &ObjectKey, owner: &Address) -> ObjectKey {
        hash_fields_bytes(&[b"BDLM_BUD_CLAIMANT_KEY_V1", raw_key, owner])
    }

    fn pending_replacement_sources(&self, key: &ObjectKey) -> Vec<ObjectKey> {
        let mut out = vec![*key];
        let mut cur = *key;
        let mut seen = BTreeSet::from([*key]);
        for _ in 0..16 {
            let Some((old, _)) = self
                .replacements
                .iter()
                .find(|(_, r)| !r.finalized && r.new == cur)
            else {
                break;
            };
            if !seen.insert(*old) {
                break;
            }
            out.push(*old);
            cur = *old;
        }
        out
    }

    fn pending_replacement_leaf(&self, key: &ObjectKey) -> ObjectKey {
        let mut cur = *key;
        let mut seen = BTreeSet::from([*key]);
        for _ in 0..16 {
            let Some(rep) = self.replacements.get(&cur) else {
                break;
            };
            if rep.finalized || !seen.insert(rep.new) {
                break;
            }
            cur = rep.new;
        }
        cur
    }

    /// Return an unfinalized predecessor object whose shares remain confirmed
    /// while `key` is awaiting custody confirmation.
    #[must_use]
    pub(crate) fn pending_confirmed_fallback(&self, key: &ObjectKey) -> Option<ObjectKey> {
        if self
            .objects
            .get(key)
            .is_none_or(|entry| entry.custody_confirmed)
        {
            return None;
        }
        self.replacements
            .iter()
            .find(|(old, r)| {
                !r.finalized
                    && r.new == *key
                    && self.objects.get(*old).is_some_and(|o| o.custody_confirmed)
            })
            .map(|(old, _)| *old)
    }

    /// Resolve `key` to its live [`ObjectEntry`], following finalized
    /// `ReplaceObject` redirects up to 16 hops while rejecting tombstoned,
    /// cyclic, or missing targets.
    #[must_use]
    pub fn resolve_live_object(&self, key: &ObjectKey) -> Option<(ObjectKey, &ObjectEntry)> {
        let mut cur = *key;
        let mut seen = BTreeSet::new();
        for _ in 0..16 {
            if !seen.insert(cur) || self.tombstones.contains_key(&cur) {
                return None;
            }
            if let Some(entry) = self.objects.get(&cur) {
                return Some((cur, entry));
            }
            let rep = self.replacements.get(&cur)?;
            if !rep.finalized {
                return None;
            }
            cur = rep.new;
        }
        None
    }

    /// Point the catalog `tag` at `object`, a live sealed object `signer`
    /// owns. The first setter owns the pointer; only it moves it later.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`] for an object that is not live,
    /// [`RegistryError::NotAuthorized`] for an object another account owns
    /// or a pointer another account set, and [`RegistryError::BadRecord`]
    /// for a public object (a catalog is sealed) or a zero tag.
    pub fn set_catalog(
        &mut self,
        tag: [u8; 32],
        signer: Address,
        object: &ObjectKey,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        if tag == [0u8; 32] {
            return Err(RegistryError::BadRecord("zero catalog tag"));
        }
        let (live_key, entry) = self
            .resolve_live_object(object)
            .ok_or(RegistryError::UnknownObject)?;
        if entry.owner != signer {
            return Err(RegistryError::NotAuthorized);
        }
        if entry.record.content_id.kind != ContentIdKind::Sealed {
            return Err(RegistryError::BadRecord("a catalog is a sealed object"));
        }
        if self
            .catalogs
            .get(&tag)
            .is_some_and(|ptr| ptr.owner != signer)
        {
            return Err(RegistryError::NotAuthorized);
        }
        if self.catalogs.len() >= MAX_CATALOGS && !self.catalogs.contains_key(&tag) {
            return Err(RegistryError::BadRecord("the catalog table is full"));
        }
        self.catalogs.insert(
            tag,
            CatalogPointer {
                owner: signer,
                object: live_key,
                epoch,
            },
        );
        Ok(())
    }

    /// The catalog pointer of `tag`.
    #[must_use]
    #[cfg(test)]
    pub fn catalog(&self, tag: &[u8; 32]) -> Option<&CatalogPointer> {
        self.catalogs.get(tag)
    }

    /// The least a paid view costs now. Every receipt stands in one table for
    /// its whole retention time, and at the plain minimum all of its places
    /// cost less than 7 BUD.
    fn paid_view_floor(&self) -> u64 {
        MIN_PAID_VIEW_FEE_ATOMS.max(crate::tokenomics::pool_deposit::crowding_floor(
            self.paid_views.len(),
            MAX_PAID_VIEWS,
        ))
    }

    /// Record an on-chain G8 paid fallback decode authorization for a public object.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidPaidView`] when the receipt ID was already
    /// used, the amount is below the floor a paid view costs now, the object is missing or
    /// tombstoned, or the object is sealed (G8 validator fallback is strictly forbidden).
    pub fn record_paid_view(
        &mut self,
        payer: Address,
        object: ObjectKey,
        receipt_id: [u8; 32],
        amount_atoms: u64,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        if amount_atoms < self.paid_view_floor() {
            return Err(RegistryError::InvalidPaidView(
                "paid view fee below minimum",
            ));
        }
        if self.paid_views.contains_key(&receipt_id) {
            return Err(RegistryError::InvalidPaidView(
                "duplicate paid view receipt",
            ));
        }
        if self.tombstones.contains_key(&object) {
            return Err(RegistryError::Tombstoned);
        }
        let retention = self.params.paid_view_retention_epochs();
        if self.paid_views.len() >= MAX_PAID_VIEWS {
            // The epoch sweep is what takes ended receipts out; a full table
            // does not wait for it.
            self.paid_views
                .retain(|_, rec| rec.paid_at_epoch.saturating_add(retention) >= epoch);
        }
        if self.paid_views.len() >= MAX_PAID_VIEWS {
            return Err(RegistryError::InvalidPaidView(
                "global paid view receipt limit reached",
            ));
        }
        let target_object = self
            .resolve_live_object(&object)
            .map(|(k, _)| k)
            .ok_or(RegistryError::UnknownObject)?;
        // Only the receipts of this object are read: a pass over the whole
        // table made each view cost what every other one had left there.
        let mut object_receipts = 0usize;
        let mut payer_object_receipts = 0usize;
        if let Some(ids) = self.local.paid_views_by_object.get_mut(&target_object) {
            let paid_views = &mut self.paid_views;
            ids.retain(|id| {
                let Some(rec) = paid_views.get(id).filter(|rec| rec.object == target_object) else {
                    return false;
                };
                if rec.paid_at_epoch.saturating_add(retention) < epoch {
                    paid_views.remove(id);
                    return false;
                }
                object_receipts += 1;
                payer_object_receipts += usize::from(rec.payer == payer);
                true
            });
        }
        if object_receipts >= MAX_PAID_VIEWS_PER_OBJECT {
            return Err(RegistryError::InvalidPaidView(
                "paid view receipt limit reached for object",
            ));
        }
        if payer_object_receipts >= MAX_PAID_VIEWS_PER_PAYER_OBJECT {
            return Err(RegistryError::InvalidPaidView(
                "paid view receipt limit reached for payer on object",
            ));
        }
        let obj = self
            .objects
            .get(&target_object)
            .ok_or(RegistryError::UnknownObject)?;
        if obj.record.content_id.kind != ContentIdKind::Public {
            return Err(RegistryError::InvalidPaidView(
                "fallback view only allowed for public objects",
            ));
        }
        self.deposit_fee(&target_object, amount_atoms);
        self.local
            .paid_views_by_object
            .entry(target_object)
            .or_default()
            .insert(receipt_id);
        self.paid_views.insert(
            receipt_id,
            PaidViewRecord {
                payer,
                object: target_object,
                amount_atoms,
                paid_at_epoch: epoch,
                consumed: false,
            },
        );
        Ok(())
    }

    /// Verify that `receipt` corresponds to a live, unconsumed on-chain [`PaidViewRecord`].
    #[must_use]
    fn verify_paid_view(&self, receipt: &PaidViewReceipt) -> bool {
        receipt.fee_paid_atoms >= MIN_PAID_VIEW_FEE_ATOMS
            && self.paid_views.get(&receipt.receipt_id).is_some_and(|rec| {
                !rec.consumed
                    && self
                        .resolve_live_object(&receipt.object)
                        .is_some_and(|(resolved, _)| {
                            resolved == rec.object
                                && self.objects.contains_key(&rec.object)
                                && !self.tombstones.contains_key(&rec.object)
                                && rec.payer == receipt.payer
                                && rec.amount_atoms >= receipt.fee_paid_atoms
                                && rec.amount_atoms >= MIN_PAID_VIEW_FEE_ATOMS
                        })
            })
    }

    /// Verify that `receipt` corresponds to an unexpired, unconsumed on-chain
    /// `PaidViewRecord` at `current_epoch` (even before `expire` sweeps the
    /// epoch boundary).
    #[must_use]
    pub fn verify_paid_view_at(&self, receipt: &PaidViewReceipt, current_epoch: u64) -> bool {
        self.verify_paid_view(receipt)
            && self.paid_views.get(&receipt.receipt_id).is_some_and(|rec| {
                current_epoch
                    <= rec
                        .paid_at_epoch
                        .saturating_add(self.params.paid_view_retention_epochs())
            })
    }

    /// Atomically verify and mark `receipt` consumed at `current_epoch`, retaining
    /// the spent entry across snapshot round-trips until its retention window
    /// expires so the same `receipt_id` can neither be redeemed twice nor
    /// re-registered before expiry.
    #[cfg(test)]
    fn consume_paid_view_at(&mut self, receipt: &PaidViewReceipt, current_epoch: u64) -> bool {
        if !self.verify_paid_view_at(receipt, current_epoch) {
            return false;
        }
        if let Some(rec) = self.paid_views.get_mut(&receipt.receipt_id) {
            rec.consumed = true;
            return true;
        }
        false
    }

    /// Return whether `receipt_id` has been redeemed while still retained.
    #[must_use]
    #[cfg(test)]
    fn is_paid_view_consumed(&self, receipt_id: &[u8; 32]) -> bool {
        self.paid_views
            .get(receipt_id)
            .is_some_and(|rec| rec.consumed)
    }

    /// Return whether `receipt_id` is still retained in the on-chain paid-view table.
    #[must_use]
    pub fn has_paid_view(&self, receipt_id: &[u8; 32]) -> bool {
        self.paid_views.contains_key(receipt_id)
    }

    /// Highest epoch observed across live `PaidViewRecord` entries, providing a
    /// monotonic lower bound against caller-omitted or backdated epoch parameters.
    #[must_use]
    pub fn observed_paid_view_epoch(&self) -> u64 {
        self.paid_views
            .values()
            .map(|rec| rec.paid_at_epoch)
            .max()
            .unwrap_or(0)
    }

    /// Every new share of `key` is confirmed, so every
    /// object it replaced releases its shares. The old commitment keeps
    /// answering, as a redirect to `key`.
    fn release_replaced(&mut self, key: &ObjectKey) {
        if self.replacements.is_empty() {
            return;
        }
        let superseded: Vec<ObjectKey> = self
            .replacements
            .iter()
            .filter(|(_, r)| r.new == *key && !r.finalized)
            .map(|(old, _)| *old)
            .collect();
        let new_base = self.objects.get(key).and_then(|o| o.record.reference.base);
        let epoch = self.epoch;
        for old in superseded {
            self.sketch_index.remove(&old);
            if let Some(obj) = self.take_object(&old) {
                let old_base = obj.record.reference.base;
                for ret in self.retirements.values_mut() {
                    for rb in &mut ret.rebases {
                        if rb.old == old && rb.new == *key {
                            rb.settled_at = Some(epoch);
                        }
                    }
                }
                if obj.record.content_id.kind == ContentIdKind::Public {
                    let digest = obj.record.content_id.digest;
                    self.public_index.remove_candidate(&digest, &old);
                    self.public_index.admit(digest, *key);
                }
                self.pay_pool(obj.endowment.remaining_balance);
                if let Some(deps) = self.base_deps.remove(&old) {
                    self.base_deps.entry(*key).or_default().extend(deps);
                }
                // An edge the old record named moves only if the new
                // record names the same base: a rebase left that base, and
                // wrote its new edge when it was proposed.
                for (base, dep_set) in &mut self.base_deps {
                    if dep_set.remove(&old) {
                        let moved_off = old_base == Some(*base) && new_base != Some(*base);
                        if !moved_off {
                            dep_set.insert(*key);
                        }
                    }
                }
                self.base_deps.retain(|_, deps| !deps.is_empty());
                for (id, rec) in &mut self.paid_views {
                    if rec.object == old {
                        rec.object = *key;
                        self.local
                            .paid_views_by_object
                            .entry(*key)
                            .or_default()
                            .insert(*id);
                    }
                }
                for nft in obj.references {
                    if let Some((_, holder)) = self.nfts.get(&nft).copied() {
                        self.nfts.insert(nft, (*key, holder));
                        if let Some(new_obj) = self.objects.get_mut(key) {
                            new_obj.references.insert(nft);
                        }
                    }
                }
            }
            if let Some(r) = self.replacements.get_mut(&old) {
                r.finalized = true;
            }
        }
    }

    /// Validate whether `nft` can be bound to `key` on behalf of `holder` without
    /// mutating registry state.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if ownership verification, tombstone, pending
    /// replacement, sealed ownership, duplicate binding, or reference-cap checks fail.
    pub(crate) fn can_bind_nft(
        &self,
        nft: NftId,
        holder: Address,
        nft_owner: Option<Address>,
        key: &ObjectKey,
    ) -> Result<(), RegistryError> {
        if self.retiring.contains(key) {
            return Err(RegistryError::Retire(
                "a retiring object takes no new reference",
            ));
        }
        self.refuse_parity(key)?;
        if nft_owner != Some(holder) {
            return Err(RegistryError::NotAuthorized);
        }
        if self.party_nfts.contains_key(&nft) {
            return Err(RegistryError::PartyBound);
        }
        if self.nfts.contains_key(&nft) {
            return Err(RegistryError::NftAlreadyBound);
        }
        if self.tombstones.contains_key(key) {
            return Err(RegistryError::Tombstoned);
        }
        if self.replacements.get(key).is_some_and(|r| !r.finalized) {
            return Err(RegistryError::BadRecord(
                "object has pending replacement; bind successor commitment",
            ));
        }
        if self.shelf.volumes.contains_key(key) {
            return Err(RegistryError::BadRecord(
                "a volume is bound member by member",
            ));
        }
        if self.shelf.bound.contains_key(&nft) {
            return Err(RegistryError::NftAlreadyBound);
        }
        let obj = self.objects.get(key).ok_or(RegistryError::UnknownObject)?;
        if obj.record.content_id.kind == ContentIdKind::Sealed && obj.owner != holder {
            return Err(RegistryError::NotAuthorized);
        }
        if obj.references.len() >= MAX_OBJECT_REFERENCES {
            return Err(RegistryError::BadRecord("object reference limit reached"));
        }
        Ok(())
    }

    /// `BindNft`: one more reference to a live object.
    ///
    /// `nft_owner` is the chain-resolved owner of `nft` from the NFT registry.
    /// Binding is refused unless `nft_owner == Some(holder)` so no account can
    /// squat an unowned or third-party NFT id.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], [`RegistryError::Tombstoned`],
    /// [`RegistryError::NotAuthorized`], [`RegistryError::NftAlreadyBound`], or
    /// [`RegistryError::BadRecord`] when `key` has a pending replacement or reached
    /// the reference cap.
    pub fn bind_nft(
        &mut self,
        nft: NftId,
        holder: Address,
        nft_owner: Option<Address>,
        key: &ObjectKey,
    ) -> Result<(), RegistryError> {
        self.can_bind_nft(nft, holder, nft_owner, key)?;
        let obj = self
            .objects
            .get_mut(key)
            .ok_or(RegistryError::UnknownObject)?;
        obj.references.insert(nft);
        self.nfts.insert(nft, (*key, holder));
        Ok(())
    }

    /// `MoveNft`: move a bound NFT to another live object, the step under a
    /// publish (sealed to public), a reseal (public to sealed) or a rebind
    /// to another copy of the same content. The old object keeps standing
    /// until its owner deletes it or it expires.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`] unless `nft_owner == Some(holder)`
    /// and the NFT is bound by `holder`, [`RegistryError::UnknownObject`] for
    /// an unbound NFT or an object that is not live, and the checks of
    /// `Self::can_bind_nft` on the new object.
    pub fn move_nft(
        &mut self,
        nft: NftId,
        holder: Address,
        nft_owner: Option<Address>,
        key: &ObjectKey,
    ) -> Result<ObjectKey, RegistryError> {
        if nft_owner != Some(holder) {
            return Err(RegistryError::NotAuthorized);
        }
        let (old, bound_by) = *self.nfts.get(&nft).ok_or(RegistryError::UnknownObject)?;
        if bound_by != holder {
            return Err(RegistryError::NotAuthorized);
        }
        if old == *key {
            return Err(RegistryError::BadRecord(
                "the NFT already names this object",
            ));
        }
        let (live, _) = self
            .resolve_live_object(key)
            .ok_or(RegistryError::UnknownObject)?;
        if live != *key {
            return Err(RegistryError::BadRecord(
                "object was replaced; move to its successor",
            ));
        }
        self.nfts.remove(&nft);
        if let Err(e) = self.can_bind_nft(nft, holder, nft_owner, key) {
            self.nfts.insert(nft, (old, bound_by));
            return Err(e);
        }
        if let Some(obj) = self.objects.get_mut(&old) {
            obj.references.remove(&nft);
        }
        let obj = self
            .objects
            .get_mut(key)
            .ok_or(RegistryError::UnknownObject)?;
        obj.references.insert(nft);
        self.nfts.insert(nft, (*key, holder));
        Ok(old)
    }

    /// The object an NFT is bound to.
    #[must_use]
    pub fn nft_object(&self, nft: &NftId) -> Option<ObjectKey> {
        self.nfts.get(nft).map(|(key, _)| *key)
    }

    /// The reference count of an object (bound NFTs plus same-owner dependent objects).
    #[must_use]
    #[cfg(test)]
    pub fn refcount(&self, key: &ObjectKey) -> u64 {
        let nft_refs = self
            .objects
            .get(key)
            .map_or(0, |o| o.references.len() as u64);
        let dep_refs = self.base_deps.get(key).map_or(0, |d| d.len() as u64);
        nft_refs.saturating_add(dep_refs)
    }

    fn delete(&mut self, key: &ObjectKey, epoch: u64, kind: TombstoneKind) {
        self.delete_chain(key, epoch, kind);
        self.complete_retirements(epoch);
    }

    /// Whether objects other than replacements of `key` still stand on it.
    fn has_dependents(&self, key: &ObjectKey) -> bool {
        self.pending_replacement_sources(key)
            .into_iter()
            .any(|k| self.base_deps.get(&k).is_some_and(|d| !d.is_empty()))
    }

    /// Delete every taken-down object whose last dependent is gone.
    fn complete_retirements(&mut self, epoch: u64) {
        loop {
            // A burned or deleted base waits for `CompleteRetire`, which
            // checks the moved NFTs' lineage; a takedown completes here.
            let done: Vec<ObjectKey> = self
                .retiring
                .iter()
                .filter(|k| {
                    !self.has_dependents(k)
                        && self
                            .retirements
                            .get(*k)
                            .is_none_or(|r| r.kind == TombstoneKind::Takedown)
                })
                .copied()
                .collect();
            if done.is_empty() {
                return;
            }
            for key in done {
                self.retiring.remove(&key);
                self.delete_chain(&key, epoch, TombstoneKind::Takedown);
            }
        }
    }

    fn delete_chain(&mut self, key: &ObjectKey, epoch: u64, kind: TombstoneKind) {
        self.drop_object(key, epoch, kind);
        // A replacement whose new object is deleted leaves no object that
        // carries the content: the references are already gone (this is the
        // burn of the last one, or expiry), so every chained replaced object
        // goes with it and no orphan redirect stands. Likewise, deleting an
        // old object (for example by a takedown) while a
        // replacement is still unfinalized removes the pending target too so
        // confirming its remaining shares cannot resurrect deleted content.
        let mut queue = vec![*key];
        let mut seen = BTreeSet::from([*key]);
        while let Some(target) = queue.pop() {
            let replaced: Vec<ObjectKey> = self
                .replacements
                .iter()
                .filter(|(_, r)| r.new == target)
                .map(|(old, _)| *old)
                .collect();
            for old in replaced {
                self.drop_object(&old, epoch, kind);
                self.replacements.remove(&old);
                if seen.insert(old) {
                    queue.push(old);
                }
            }
            if let Some(next) = self
                .replacements
                .get(&target)
                .filter(|r| !r.finalized)
                .map(|r| r.new)
            {
                self.replacements.remove(&target);
                self.drop_object(&next, epoch, kind);
                if seen.insert(next) {
                    queue.push(next);
                }
            }
        }
    }

    /// Stand a custody-complete object as a candidate for its public
    /// digest. First-writer-wins is gone: a full row evicts its weakest
    /// candidate by the deterministic quality order - an unconfirmed
    /// custody first, then a row with lost or unconfirmed shares, both in
    /// canonical order - and when all three fully stand, the newcomer
    /// waits; resolution already succeeds through any standing candidate.
    fn admit_public_candidate(&mut self, digest: [u8; 32], key: ObjectKey) {
        if self.public_index.admit(digest, key) {
            return;
        }
        let quality = |candidate: &ObjectKey| -> u8 {
            self.objects.get(candidate).map_or(0, |e| {
                if !e.custody_confirmed {
                    0
                } else if !e.custody_stands() {
                    1
                } else {
                    2
                }
            })
        };
        let evict = self
            .public_index
            .candidates(&digest)
            .iter()
            .copied()
            .filter(|candidate| quality(candidate) < 2)
            .min_by_key(|candidate| (quality(candidate), *candidate));
        if let Some(evict) = evict {
            self.public_index.replace_candidate(&digest, &evict, key);
        }
    }

    /// Forget one live object: its public-index row, its references and its
    /// shares. The replacement record, if any, is the caller's business.
    fn drop_object(&mut self, key: &ObjectKey, epoch: u64, kind: TombstoneKind) {
        self.retiring.remove(key);
        self.retirements.remove(key);
        self.handovers.remove(key);
        self.sketch_index.remove(key);
        if let Some(obj) = self.take_object(key) {
            self.unlink_map(key, obj.owner);
            self.forget_volume(key);
            self.forget_sealed(key, &obj.owner);
            // Early burn or replacement never refunds prior storage fees; any
            // undistributed balance enters the Network Security Pool.
            self.pay_pool(obj.endowment.remaining_balance);
            if obj.record.content_id.kind == ContentIdKind::Public {
                self.public_index
                    .remove_candidate(&obj.record.content_id.digest, key);
            }
            for nft in obj.references {
                self.nfts.remove(&nft);
            }
            self.base_deps.remove(key);
            // The object's own edges are named by its record. A replacement
            // can move an edge onto an object that does not name it, so only
            // while replacements exist is every edge set searched.
            if self.replacements.is_empty() {
                if let Some(base) = obj.record.reference.base {
                    if let Some(deps) = self.base_deps.get_mut(&base) {
                        deps.remove(key);
                        if deps.is_empty() {
                            self.base_deps.remove(&base);
                        }
                    }
                }
            } else {
                for deps in self.base_deps.values_mut() {
                    deps.remove(key);
                }
                self.base_deps.retain(|_, deps| !deps.is_empty());
            }
            if let Some(ids) = self.local.paid_views_by_object.remove(key) {
                for id in ids {
                    if self
                        .paid_views
                        .get(&id)
                        .is_some_and(|rec| rec.object == *key)
                    {
                        self.paid_views.remove(&id);
                    }
                }
            }
            // An expiry or a deletion leaves a tombstone only for an object
            // whose custody was confirmed, so nodes purge its symbols; it
            // blocks nothing and is pruned after the retention time. A
            // takedown always leaves one.
            if obj.custody_confirmed || kind == TombstoneKind::Takedown {
                self.tombstones.insert(*key, Tombstone { kind, epoch });
            }
            self.deletions.0.push((*key, Tombstone { kind, epoch }));
            if let Some(parity) = self.part_outer(key) {
                self.drop_object(&parity, epoch, kind);
            }
        }
    }

    /// The objects removed since the last call, in removal order. The
    /// block-end step drains them into `Deletion` facts.
    pub fn take_deletions(&mut self) -> Vec<(ObjectKey, Tombstone)> {
        std::mem::take(&mut self.deletions.0)
    }

    /// Queue a deletion of `key` in this epoch, without an object behind it.
    #[cfg(test)]
    pub(crate) fn note_deletion(&mut self, key: &ObjectKey, kind: TombstoneKind) {
        let epoch = self.epoch;
        self.deletions.0.push((*key, Tombstone { kind, epoch }));
    }

    /// Who stands on `key`: the holders of NFTs bound to it that are not its
    /// owner, and the owners of objects built on it that are not its owner.
    /// A sealed object and a `no_base` object have no one standing on them:
    /// a foreign NFT on a `no_base` object never stops its deletion.
    #[must_use]
    fn standing(&self, key: &ObjectKey) -> BTreeSet<Address> {
        let mut out = BTreeSet::new();
        let Some(obj) = self.objects.get(key) else {
            return out;
        };
        if obj.record.content_id.kind == ContentIdKind::Sealed || obj.record.reference.no_base {
            return out;
        }
        for nft in &obj.references {
            if let Some((_, holder)) = self.nfts.get(nft) {
                if *holder != obj.owner {
                    out.insert(*holder);
                }
            }
        }
        for dep in self.base_deps.get(key).into_iter().flatten() {
            if let Some(d) = self.objects.get(dep) {
                if d.owner != obj.owner {
                    out.insert(d.owner);
                }
            }
        }
        out
    }

    /// Whether an NFT that is not the owner's is bound to `key`, counted
    /// only where [`Self::standing`] counts it.
    fn foreign_nft_stands(&self, key: &ObjectKey) -> bool {
        let Some(obj) = self.objects.get(key) else {
            return false;
        };
        if obj.record.content_id.kind == ContentIdKind::Sealed || obj.record.reference.no_base {
            return false;
        }
        obj.references.iter().any(|nft| {
            self.nfts
                .get(nft)
                .is_some_and(|(_, holder)| *holder != obj.owner)
        })
    }

    /// What removing `key` does now: deleted when nothing stands on it,
    /// handed over when others stand on it, refused when only the owner's
    /// own dependents do. Under the rebase rule, a base only foreign
    /// dependents stand on retires by rebase; a foreign NFT hands over
    /// under either rule.
    #[must_use]
    fn removal(&self, key: &ObjectKey) -> Removal {
        let standing = self.standing(key);
        let has_deps = self.has_dependents(key);
        match self.params.reference.retire_mode {
            RetireMode::Handover => {
                if !standing.is_empty() {
                    Removal::Handover
                } else if has_deps {
                    Removal::HasOwnDependents
                } else {
                    Removal::Delete
                }
            }
            RetireMode::Rebase => {
                // A map stands on byte ranges no rebase re-encodes: a base
                // under a map is handed over whatever the mode.
                let under_a_map = self.has_map_dependent(key);
                if under_a_map && standing.is_empty() {
                    Removal::HasOwnDependents
                } else if self.foreign_nft_stands(key) || under_a_map {
                    Removal::Handover
                } else if has_deps {
                    Removal::Rebase
                } else {
                    Removal::Delete
                }
            }
        }
    }

    /// The fee a removal by `signer` pays: `fees.min_fee` when it starts a
    /// handover, else nothing. `nft` names the reference a burn removes.
    #[must_use]
    pub fn handover_fee(&self, key: &ObjectKey, signer: &Address, nft: Option<&NftId>) -> u64 {
        let Some(obj) = self.objects.get(key) else {
            return 0;
        };
        if obj.owner != *signer || self.retiring.contains(key) {
            return 0;
        }
        if let Some(nft) = nft {
            if self.nfts.get(nft).is_none_or(|(_, h)| h != signer) || self.owner_nfts_on(key) > 1 {
                return 0;
            }
        }
        if self.removal(key) == Removal::Handover {
            self.params.fees.min_fee
        } else {
            0
        }
    }

    /// The share `holder` pays to bind an NFT to `key`: on another account's
    /// public object, `shared_public_reference_fee_epochs` over the object's
    /// physical bytes, the references after the bind and its remaining
    /// epochs; nothing on its own or a sealed object.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], or [`RegistryError::FeeOverflow`].
    pub fn reference_fee(
        &self,
        holder: &Address,
        key: &ObjectKey,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        let obj = self.objects.get(key).ok_or(RegistryError::UnknownObject)?;
        if obj.owner == *holder || obj.record.content_id.kind != ContentIdKind::Public {
            return Ok(0);
        }
        let after = u64::try_from(obj.references.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let remaining = obj.expires_at.saturating_sub(epoch).max(1);
        super::fees::shared_public_reference_fee_epochs(
            obj.endowment.fee_record.user_physical_bytes.max(1),
            after,
            remaining,
            &self.fees_now(),
        )
        .map_err(|_| RegistryError::FeeOverflow)
    }

    /// Put `fee` into `key`'s endowment, split as every storage fee is.
    pub fn deposit_fee(&mut self, key: &ObjectKey, fee: u64) {
        if fee == 0 {
            return;
        }
        let paid = self.split_fee(fee);
        self.close_stream(key);
        if let Some(obj) = self.objects.get_mut(key) {
            obj.endowment.deposit(paid);
        }
        self.open_stream(key);
    }

    /// Say whether the transaction about to be applied pays a gateway its
    /// share of the storage fee. Every deposit it makes is split that way, so
    /// the endowments never count what the gateway was paid, nor lose what no
    /// gateway took.
    pub(crate) const fn begin_fees(&mut self, pays_gateway: bool) {
        self.local.pays_gateway = pays_gateway;
        self.local.gateway_share = 0;
    }

    /// What the last transaction left to its gateway: the sum over its
    /// deposits, for a share of the whole fee may round to an atom more than
    /// the endowments gave up.
    pub(crate) const fn gateway_share(&self) -> u64 {
        self.local.gateway_share
    }

    const fn split_fee(&mut self, fee: u64) -> FeeSplit {
        if !self.local.pays_gateway {
            return FeeSplit::without_gateway(fee);
        }
        let split = split_storage_fee(fee);
        self.local.gateway_share = self.local.gateway_share.saturating_add(split.gateway_share);
        split
    }

    /// What the Endowment account has to hold: what is left of every object,
    /// and what the next epoch boundary pays out.
    #[cfg(test)]
    pub(crate) fn endowment_owed(&self) -> u128 {
        let left = self.objects.values().map(|o| self.unspent(o));
        let accrued = self.book.accrued.values().copied();
        let owed = self.custody_credits.values().copied();
        left.chain(accrued)
            .chain(owed)
            .chain([self.book.extra, self.forfeited_pool_total])
            .map(u128::from)
            .sum()
    }

    /// Keep a reward the boundary could not pay, for the next one.
    pub(crate) fn owe_custody_reward(&mut self, validator: Address, atoms: u64) {
        let owed = self.custody_credits.entry(validator).or_insert(0);
        *owed = owed.saturating_add(atoms);
    }

    /// Keep a forfeited amount the boundary could not move, for the next one.
    pub(crate) const fn owe_security_pool(&mut self, atoms: u64) {
        self.forfeited_pool_total = self.forfeited_pool_total.saturating_add(atoms);
    }

    /// How many NFTs the owner of `key` has bound to it.
    fn owner_nfts_on(&self, key: &ObjectKey) -> usize {
        let Some(obj) = self.objects.get(key) else {
            return 0;
        };
        obj.references
            .iter()
            .filter(|nft| {
                self.nfts
                    .get(*nft)
                    .is_some_and(|(_, holder)| *holder == obj.owner)
            })
            .count()
    }

    /// The NFTs handovers burned since the last call, with their holders:
    /// the epoch step burns them in the NFT registry.
    pub fn take_nft_burns(&mut self) -> Vec<(NftId, Address)> {
        std::mem::take(&mut self.nft_burns.0)
    }

    /// `BurnReference`. A holder who is not the object's owner only unbinds
    /// its NFT; the object is never deleted for it. The owner's NFT, while
    /// the owner has another on the object, only unbinds too. The owner's
    /// last NFT removes the object by `Self::removal`: deleted once no
    /// reference is left, handed over with the NFT `Burning` until the
    /// draw, retired by rebase with the NFT `Burning` until
    /// `CompleteRetire`, or refused while only the owner's own dependents
    /// stand on it. Returns whether the object was deleted.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownNft`], [`RegistryError::NotAuthorized`],
    /// [`RegistryError::HasDependents`], or [`RegistryError::Retire`] for an
    /// NFT already burning.
    pub fn burn_reference(
        &mut self,
        nft: &NftId,
        signer: &Address,
        epoch: u64,
    ) -> Result<bool, RegistryError> {
        let (key, holder) = *self.nfts.get(nft).ok_or(RegistryError::UnknownNft)?;
        if holder != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        if self.is_burning(nft) {
            return Err(RegistryError::Retire("the NFT is already burning"));
        }
        self.refuse_if_sale_locked(&key, epoch)?;
        let owner = self
            .objects
            .get(&key)
            .ok_or(RegistryError::UnknownObject)?
            .owner;
        if owner != *signer || self.owner_nfts_on(&key) > 1 || self.retiring.contains(&key) {
            self.unbind(nft, &key);
            return Ok(false);
        }
        match self.removal(&key) {
            Removal::Handover => {
                self.begin_retire(
                    key,
                    TombstoneKind::OwnerDeleted,
                    Some((*nft, holder)),
                    epoch,
                    RetireMode::Handover,
                );
                Ok(false)
            }
            Removal::Rebase => {
                self.begin_retire(
                    key,
                    TombstoneKind::OwnerDeleted,
                    Some((*nft, holder)),
                    epoch,
                    RetireMode::Rebase,
                );
                Ok(false)
            }
            Removal::HasOwnDependents => Err(RegistryError::HasDependents),
            Removal::Delete => {
                self.unbind(nft, &key);
                let empty = self
                    .objects
                    .get(&key)
                    .is_some_and(|o| o.references.is_empty());
                if empty {
                    self.delete(&key, epoch, TombstoneKind::OwnerDeleted);
                }
                Ok(empty)
            }
        }
    }

    fn unbind(&mut self, nft: &NftId, key: &ObjectKey) {
        self.nfts.remove(nft);
        if let Some(obj) = self.objects.get_mut(key) {
            obj.references.remove(nft);
        }
    }

    /// `DeleteObject`, by the object's owner only. Nothing standing on it:
    /// it is deleted now, and the commitment is tombstoned when its custody
    /// was confirmed. Others standing on it: it is handed over to one of
    /// them at the draw (`Self::removal`). Only the owner's own
    /// dependents on it: refused.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], [`RegistryError::NotAuthorized`] when
    /// `signer` is not the object's owner, [`RegistryError::HasDependents`],
    /// or [`RegistryError::Retire`] for an object already retiring.
    pub fn delete_object(
        &mut self,
        key: &ObjectKey,
        signer: &Address,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        let owner = self
            .objects
            .get(key)
            .ok_or(RegistryError::UnknownObject)?
            .owner;
        if owner != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        self.refuse_if_sale_locked(key, epoch)?;
        self.refuse_shared_volume(key)?;
        self.refuse_parity(key)?;
        let live_leaf = self.pending_replacement_leaf(key);
        let lineage = self.pending_replacement_sources(&live_leaf);
        if lineage
            .iter()
            .any(|k| self.objects.get(k).is_some_and(|o| o.owner != *signer))
        {
            return Err(RegistryError::NotAuthorized);
        }
        if self.retiring.contains(key)
            || self.retirements.contains_key(key)
            || lineage.iter().any(|k| self.retirements.contains_key(k))
        {
            return Err(RegistryError::Retire("already retiring"));
        }
        match self.removal(key) {
            Removal::Handover => {
                self.begin_retire(
                    *key,
                    TombstoneKind::OwnerDeleted,
                    None,
                    epoch,
                    RetireMode::Handover,
                );
            }
            Removal::Rebase => {
                self.begin_retire(
                    *key,
                    TombstoneKind::OwnerDeleted,
                    None,
                    epoch,
                    RetireMode::Rebase,
                );
            }
            Removal::HasOwnDependents => return Err(RegistryError::HasDependents),
            Removal::Delete => self.delete(key, epoch, TombstoneKind::OwnerDeleted),
        }
        Ok(())
    }

    /// Turn `key` `Retiring`: refused as a base from now on, served only to
    /// resolve its dependents, its successor drawn at the seed epoch.
    fn begin_retire(
        &mut self,
        key: ObjectKey,
        kind: TombstoneKind,
        burning: Option<(NftId, Address)>,
        epoch: u64,
        mode: RetireMode,
    ) {
        self.retiring.insert(key);
        self.retirements.entry(key).or_insert(Retirement {
            kind,
            began_at: epoch,
            burning,
            successor: None,
            rebases: Vec::new(),
            mode,
        });
    }

    /// Check whether a chain-verified NFT transfer (`from -> to`) is permitted
    /// by the B.U.D. registry without mutating state.
    ///
    /// Returns `Ok(false)` when `nft` has no B.U.D. binding, `Ok(true)` when
    /// bound and transferable, or an error when `from` is not the recorded
    /// holder or a delta/base dependency requires standalone rehydration first.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`], [`RegistryError::UnknownObject`], or
    /// [`RegistryError::CrossOwnerDependency`].
    pub fn can_transfer_nft_reference(
        &self,
        nft: &NftId,
        from: &Address,
        to: &Address,
    ) -> Result<bool, RegistryError> {
        if self.party_nfts.contains_key(nft) {
            return Err(RegistryError::PartyBound);
        }
        let Some((key, holder)) = self.nfts.get(nft).copied() else {
            return Ok(false);
        };
        if holder != *from {
            return Err(RegistryError::NotAuthorized);
        }
        if self.is_burning(nft) {
            return Err(RegistryError::Retire("a burning NFT does not move"));
        }
        // A listing speaks for the owner that wrote it: its proceeds and its
        // bond go to that seller, and only that seller can delist it. Moved
        // under it, the NFT (and with it the object) would belong to an
        // account that cannot stop the old owner selling the key, collects
        // nothing, and cannot delete, burn or replace its own object while
        // the listing stands. The seller delists first, as a delete or a
        // burn must, and a sale in flight keeps the listing until it settles.
        if self.sales.listing_of(&key).is_some() {
            return Err(RegistryError::Sale(SaleError::AlreadyListed));
        }
        let obj = self.objects.get(&key).ok_or(RegistryError::UnknownObject)?;
        if self.tombstones.contains_key(&key) {
            return Err(RegistryError::UnknownObject);
        }
        // The owner gave the object up and the draw unbinds its NFTs: whoever
        // took one now would hold an NFT over nothing.
        if obj.owner == *from && self.retirements.contains_key(&key) {
            return Err(RegistryError::Retire(
                "the owner's NFTs on an object it gave up do not move",
            ));
        }
        // Public bases and derivatives belong to anyone; only a sealed
        // dependency keeps its two objects with one owner.
        if from != to && obj.owner == *from && obj.record.content_id.kind == ContentIdKind::Sealed {
            let lineage = self.pending_replacement_sources(&key);
            for (base, deps) in &self.base_deps {
                if lineage.iter().any(|k| deps.contains(k)) {
                    let base_live = self.pending_replacement_leaf(base);
                    let conflict = self
                        .objects
                        .get(base)
                        .is_some_and(|base_obj| base_obj.owner != *to)
                        || self
                            .objects
                            .get(&base_live)
                            .is_some_and(|base_obj| base_obj.owner != *to);
                    if conflict {
                        return Err(RegistryError::CrossOwnerDependency);
                    }
                }
            }
            for base_k in &lineage {
                if let Some(deps) = self.base_deps.get(base_k) {
                    for dep in deps {
                        let dep_live = self.pending_replacement_leaf(dep);
                        let conflict = self
                            .objects
                            .get(dep)
                            .is_some_and(|dep_obj| dep_obj.owner != *to)
                            || self
                                .objects
                                .get(&dep_live)
                                .is_some_and(|dep_obj| dep_obj.owner != *to);
                        if conflict {
                            return Err(RegistryError::CrossOwnerDependency);
                        }
                    }
                }
            }
        }
        Ok(true)
    }

    /// Synchronize a chain-verified NFT ownership transfer (`from -> to`) into
    /// [`BudRegistry`], moving grant/burn authority on `nft` (and updating
    /// `obj.owner` when all live references now belong to `to`).
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownNft`], [`RegistryError::NotAuthorized`],
    /// [`RegistryError::UnknownObject`], or [`RegistryError::CrossOwnerDependency`].
    pub fn transfer_nft_reference(
        &mut self,
        nft: &NftId,
        from: &Address,
        to: &Address,
    ) -> Result<(), RegistryError> {
        if !self.can_transfer_nft_reference(nft, from, to)? {
            return Err(RegistryError::UnknownNft);
        }
        let (key, _) = self
            .nfts
            .get(nft)
            .copied()
            .ok_or(RegistryError::UnknownNft)?;
        self.nfts.insert(*nft, (key, *to));
        let all_held_by_to = self.objects.get(&key).is_some_and(|obj| {
            obj.owner == *from
                && !obj.references.is_empty()
                && obj
                    .references
                    .iter()
                    .all(|r| self.nfts.get(r).is_some_and(|(_, h)| h == to))
        });
        if all_held_by_to {
            for lineage_key in self.pending_replacement_sources(&key) {
                if let Some(obj) = self.objects.get_mut(&lineage_key) {
                    if obj.owner == *from {
                        obj.owner = *to;
                    }
                }
            }
        }
        Ok(())
    }

    /// Check whether a chain-verified `NftBurn` can release `nft`: the last
    /// reference of a base with dependents begins its retirement.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`], [`RegistryError::UnknownObject`], or
    /// [`RegistryError::Retire`] for an NFT already burning.
    pub fn can_release_verified_nft_reference(
        &self,
        nft: &NftId,
        signer: &Address,
    ) -> Result<bool, RegistryError> {
        let Some((key, holder)) = self.nfts.get(nft).copied() else {
            return Ok(false);
        };
        if holder != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        if !self.objects.contains_key(&key) {
            return Err(RegistryError::UnknownObject);
        }
        // The last reference of a base with dependents begins its
        // retirement rather than failing.
        if self.is_burning(nft) {
            return Err(RegistryError::Retire("the NFT is already burning"));
        }
        Ok(true)
    }

    /// Release `nft`'s B.U.D. reference after on-chain `NftRegistry::burn`
    /// verified ownership. Deletes and tombstones the object when `signer` owns
    /// the object and zero references remain; if a non-owner bound a third-party
    /// public object and burns their sole NFT, detaches only the NFT reference.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`], [`RegistryError::UnknownObject`], or
    /// [`RegistryError::Retire`].
    pub fn release_verified_nft_reference(
        &mut self,
        nft: &NftId,
        signer: &Address,
        epoch: u64,
    ) -> Result<bool, RegistryError> {
        if !self.can_release_verified_nft_reference(nft, signer)? {
            return Ok(false);
        }
        match self.burn_reference(nft, signer, epoch) {
            Ok(deleted) => Ok(deleted),
            Err(RegistryError::NotAuthorized) => {
                // Chain verified `signer` owns this SocialFi NFT, while the
                // underlying public object is owned by another uploader: detach
                // only the burned NFT reference without tombstoning their object.
                let (key, _) = self.nfts.remove(nft).ok_or(RegistryError::UnknownNft)?;
                if let Some(obj) = self.objects.get_mut(&key) {
                    obj.references.remove(nft);
                }
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Register a same-owner dependency (`dependent` relies on `base` via delta or crop).
    /// Records name their base themselves; this edge exists for tests only.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], [`RegistryError::CrossOwnerDependency`],
    /// or [`RegistryError::BadRecord`] for a base that was taken down.
    #[cfg(test)]
    pub(crate) fn register_dependency(
        &mut self,
        dependent: ObjectKey,
        base: ObjectKey,
    ) -> Result<(), RegistryError> {
        if dependent == base {
            return Err(RegistryError::BadRecord("self dependency"));
        }
        let dep_owner = self
            .objects
            .get(&dependent)
            .ok_or(RegistryError::UnknownObject)?
            .owner;
        let base_owner = self
            .objects
            .get(&base)
            .ok_or(RegistryError::UnknownObject)?
            .owner;
        if !check_same_owner_dependency(&dep_owner, &base_owner) {
            return Err(RegistryError::CrossOwnerDependency);
        }
        if self.retiring.contains(&base) {
            return Err(RegistryError::BadRecord("the base was taken down"));
        }
        // On the chain a dependent's record names its base, and dropping it
        // releases the edge through that name: the edge built here does the
        // same.
        if let Some(entry) = self.objects.get_mut(&dependent) {
            entry.record.reference.base = Some(base);
        }
        self.base_deps.entry(base).or_default().insert(dependent);
        Ok(())
    }

    /// Detach `dependent` from `base` after standalone rehydration (tests only).
    #[cfg(test)]
    pub(crate) fn detach_dependency(
        &mut self,
        dependent: &ObjectKey,
        base: &ObjectKey,
        epoch: u64,
    ) {
        let dep_keys = self.pending_replacement_sources(dependent);
        let base_keys = self.pending_replacement_sources(base);
        for base_k in base_keys {
            let mut remove_entry = false;
            if let Some(set) = self.base_deps.get_mut(&base_k) {
                for dep_k in &dep_keys {
                    set.remove(dep_k);
                }
                remove_entry = set.is_empty();
            }
            if remove_entry {
                self.base_deps.remove(&base_k);
                let live_k = self.pending_replacement_leaf(&base_k);
                let has_refs = self
                    .objects
                    .get(&base_k)
                    .is_some_and(|o| !o.references.is_empty())
                    || self
                        .objects
                        .get(&live_k)
                        .is_some_and(|o| !o.references.is_empty());
                if !has_refs
                    && self.objects.contains_key(&base_k)
                    && self.replacements.get(&base_k).is_none_or(|r| r.finalized)
                {
                    self.delete(&base_k, epoch, TombstoneKind::OwnerDeleted);
                } else {
                    self.complete_retirements(epoch);
                }
            }
        }
    }

    /// `IssueViewGrant`: verify the signer holds `nft`, `row.grant_tag` binds to
    /// `(nft, grant_nonce)` and the capsule bytes fit the row, then record the
    /// 112-byte [`GrantRow`], which names no content, issuer or grantee. The
    /// capsule bytes are not kept: the row holds their commitment.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownNft`], [`RegistryError::NotAuthorized`],
    /// [`RegistryError::UnknownObject`], or [`RegistryError::Grant`] if the tag is
    /// mismatched, live or revoked, the row is expired or malformed, or the
    /// capsule does not fit it.
    pub fn issue_view_grant(
        &mut self,
        nft: &NftId,
        grant_nonce: &[u8; 32],
        signer: &Address,
        (row, capsule): (GrantRow, &[u8]),
        epoch: u64,
    ) -> Result<(), RegistryError> {
        self.validate_view_grant(nft, grant_nonce, signer, (&row, capsule), epoch)?;
        if row.policy.contains(GrantPolicy::BOARD) {
            let members = self
                .board_selection(&row.grant_tag)
                .map_err(|_| RegistryError::Grant(GrantBudError::InvalidCapsule))?;
            self.board_grants.insert(row.grant_tag, members);
        }
        self.grants.insert(row.grant_tag, row);
        Ok(())
    }

    /// Check grant issuance without changing registry state.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if the NFT, object, signer, tag, grant row or
    /// capsule is invalid.
    pub(crate) fn validate_view_grant(
        &self,
        nft: &NftId,
        grant_nonce: &[u8; 32],
        signer: &Address,
        (row, capsule): (&GrantRow, &[u8]),
        epoch: u64,
    ) -> Result<(), RegistryError> {
        let (key, holder) = *self.nfts.get(nft).ok_or(RegistryError::UnknownNft)?;
        if holder != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        if self.tombstones.contains_key(&key) || !self.objects.contains_key(&key) {
            return Err(RegistryError::UnknownObject);
        }
        if super::grants::compute_grant_tag(nft, grant_nonce) != row.grant_tag {
            return Err(RegistryError::Grant(GrantBudError::InvalidGrantTag));
        }
        if self.grants.contains_key(&row.grant_tag)
            || self.revoked_grants.contains_key(&row.grant_tag)
        {
            return Err(RegistryError::Grant(GrantBudError::DuplicateOrRevokedTag));
        }
        row.validate_for_issue(epoch)?;
        if self.view_grant_rows() >= MAX_VIEW_GRANTS {
            return Err(RegistryError::Grant(GrantBudError::TableFull));
        }
        // Before these rows a time-lock bit was kept and never enforced: a
        // chain that has it on record reads it as it did.
        if self.params.sealed_moves_at(epoch) {
            row.check_time_lock(epoch)?;
        } else if row.opens_at_epoch != 0 {
            return Err(RegistryError::Grant(GrantBudError::ReservedNotZero));
        }
        let capsule = super::grants::check_capsule(row, capsule)?;
        if capsule.is_board() {
            // A board capsule names exactly the members the rule selects for
            // its tag under this epoch's seed, and lives a bounded time.
            let selected = self
                .board_selection(&row.grant_tag)
                .map_err(|_| RegistryError::Grant(GrantBudError::InvalidCapsule))?;
            check_board_capsule(&capsule, &selected)
                .map_err(|_| RegistryError::Grant(GrantBudError::InvalidCapsule))?;
            let longest = MAX_BOARD_CAPSULE_DAYS.saturating_mul(self.epochs_per_day());
            if row.expires_at_epoch.saturating_sub(epoch) > longest {
                return Err(RegistryError::BadLifetime);
            }
        }
        Ok(())
    }

    /// Epochs in one day under the chain's epoch length.
    fn epochs_per_day(&self) -> u64 {
        (86_400 / self.params.epoch_secs.max(1)).max(1)
    }

    /// The board members a capsule for `grant_tag` names under the current
    /// HCLE epoch seed, in ascending order.
    ///
    /// # Errors
    ///
    /// [`KeyReleaseError::TooFewMembers`] when the lanes seat too few.
    pub fn board_selection(&self, grant_tag: &[u8; 32]) -> Result<Vec<Address>, KeyReleaseError> {
        select_members(&self.board_keys, grant_tag, &self.selection_seed)
    }

    /// The public contents whose digest begins with these 20 bits, each with
    /// an object that holds it.
    #[must_use]
    pub fn public_digests(
        &self,
        prefix: super::dedup_index::DigestPrefix,
    ) -> Vec<([u8; 32], ObjectKey)> {
        self.public_index.basket(prefix)
    }

    /// A seated board key.
    #[must_use]
    pub fn board_key(&self, member: &Address) -> Option<&BoardKey> {
        self.board_keys.get(member)
    }

    /// The consumption of a board grant, if it was consumed.
    #[must_use]
    pub fn consumption(&self, grant_tag: &[u8; 32]) -> Option<&Consumption> {
        self.consumptions.get(grant_tag)
    }

    /// `RegisterBoardKey`: seat (or replace) `member`'s board receive key.
    /// `lane` is the member's lane as the executor read it from the
    /// validator sets; an account in neither lane is refused.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`] without a lane,
    /// [`RegistryError::BadRecord`] for a key that is not X-Wing.
    pub fn register_board_key(
        &mut self,
        member: Address,
        lane: Option<Lane>,
        kem_public: Vec<u8>,
    ) -> Result<(), RegistryError> {
        let lane = lane.ok_or(RegistryError::NotAuthorized)?;
        if kem_public.len() != crate::crypto::hpke::HPKE_PUBLIC_KEY_LEN {
            return Err(RegistryError::BadRecord(
                "a board key is an X-Wing receive key",
            ));
        }
        self.board_keys
            .insert(member, BoardKey { lane, kem_public });
        Ok(())
    }

    /// Everyone with a seated board key.
    pub(crate) fn board_members(&self) -> Vec<Address> {
        self.board_keys.keys().copied().collect()
    }

    /// Seat every board key in the lane its member is in now, and unseat the
    /// members that are in none: a capsule's shares go to stake that stands,
    /// and to somebody still there to release them.
    pub(crate) fn reseat_board(&mut self, lanes: &BTreeMap<Address, Option<Lane>>) {
        self.board_keys
            .retain(|member, key| match lanes.get(member).copied().flatten() {
                Some(lane) => {
                    key.lane = lane;
                    true
                }
                None => false,
            });
    }

    /// `ConsumeGrant`: claim a live board grant with an ephemeral receive
    /// key and escrow `fee_atoms` for the members that release. A grant is
    /// consumed once: a `ONCE` row's second request is refused, and so is
    /// any board row's.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Grant`] for an unknown, expired or non-board grant,
    /// or one already consumed; [`RegistryError::BadRecord`] for an
    /// ephemeral key that is not X-Wing.
    pub fn consume_grant(
        &mut self,
        payer: Address,
        grant_tag: &[u8; 32],
        ephemeral_public: Vec<u8>,
        (fee_atoms, height, epoch): (u64, u64, u64),
    ) -> Result<(), RegistryError> {
        let row = self
            .active_grant(grant_tag, epoch)
            .ok_or(RegistryError::Grant(GrantBudError::UnknownGrant))?;
        if !row.policy.contains(GrantPolicy::BOARD) || !self.board_grants.contains_key(grant_tag) {
            return Err(RegistryError::Grant(GrantBudError::PolicyNeedsBoard));
        }
        if u64::from(row.opens_at_epoch) > epoch {
            return Err(RegistryError::Grant(GrantBudError::NotOpenYet));
        }
        // A sold capsule opens for the buyer who paid for it, and no one
        // else: the purchase, not the request, decides.
        if row.policy.contains(GrantPolicy::SALE)
            && self.sales.board_buyer(grant_tag) != Some(payer)
        {
            return Err(RegistryError::Sale(SaleError::NotParty));
        }
        if self.consumptions.contains_key(grant_tag) {
            return Err(RegistryError::Grant(GrantBudError::DuplicateOrRevokedTag));
        }
        if ephemeral_public.len() != crate::crypto::hpke::HPKE_PUBLIC_KEY_LEN {
            return Err(RegistryError::BadRecord(
                "an ephemeral key is an X-Wing receive key",
            ));
        }
        self.consumptions.insert(
            *grant_tag,
            Consumption {
                payer,
                ephemeral_public,
                height,
                fee_atoms,
                reported: Vec::new(),
                paid: 0,
            },
        );
        Ok(())
    }

    /// `ReportRelease`: a member of the grant's capsule reports that it
    /// released its share and takes its part of the fee; or, once the grant
    /// has ended, the payer takes back what no member earned. Returns the
    /// atoms the signer is paid from the grant's escrow account.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Grant`] for a grant never consumed;
    /// [`RegistryError::NotAuthorized`] for a signer that is neither a
    /// member that has not reported nor the payer of an ended grant.
    pub fn report_release(
        &mut self,
        signer: &Address,
        grant_tag: &[u8; 32],
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        let live = self.active_grant(grant_tag, epoch).is_some();
        let members = self
            .board_grants
            .get(grant_tag)
            .cloned()
            .unwrap_or_default();
        let consumption = self
            .consumptions
            .get_mut(grant_tag)
            .ok_or(RegistryError::Grant(GrantBudError::UnknownGrant))?;
        if members.contains(signer) && !consumption.reported.contains(signer) {
            let payout = consumption.next_payout();
            consumption.reported.push(*signer);
            consumption.paid = consumption.paid.saturating_add(payout);
            return Ok(payout);
        }
        // While a sale of the grant is in flight its reports decide who is
        // paid, so the payer's reclaim waits for `CloseSale`.
        if !live && *signer == consumption.payer && self.sales.board_buyer(grant_tag).is_none() {
            let rest = consumption.fee_atoms.saturating_sub(consumption.paid);
            self.consumptions.remove(grant_tag);
            self.board_grants.remove(grant_tag);
            return Ok(rest);
        }
        Err(RegistryError::NotAuthorized)
    }

    /// The Polen sale book.
    #[must_use]
    pub const fn sales(&self) -> &SaleBook {
        &self.sales
    }

    /// Refuse a delete, burn or replacement of an object that is listed, or
    /// sold and still inside its `sale_lock_until`.
    fn refuse_if_sale_locked(&self, key: &ObjectKey, epoch: u64) -> Result<(), RegistryError> {
        if self.sales.locks_object(key, epoch) {
            let until = self.sales.sale_lock_until(key).unwrap_or(epoch);
            return Err(RegistryError::SaleLocked(until.max(epoch)));
        }
        Ok(())
    }

    /// `ListForSale`: list a sealed object the seller owns and whose NFT
    /// they hold. The visibility machine moves it from sealed to listed in
    /// place. A board listing names a live `BOARD | SALE | ONCE` grant of
    /// that NFT, proven by its nonce, not yet consumed. Returns the listing
    /// id and the bond to escrow.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownNft`], [`RegistryError::NotAuthorized`],
    /// [`RegistryError::UnknownObject`], [`RegistryError::Tombstoned`],
    /// [`RegistryError::BadRecord`] for public content or a preview that is
    /// not live public content, [`RegistryError::Grant`] for a board grant
    /// that does not qualify, or [`RegistryError::Sale`].
    pub fn list_for_sale(
        &mut self,
        seller: &Address,
        nft: &NftId,
        terms: ListingTerms,
        grant_nonce: Option<[u8; 32]>,
        epoch: u64,
    ) -> Result<([u8; 32], SaleFlow), RegistryError> {
        let (key, holder) = *self.nfts.get(nft).ok_or(RegistryError::UnknownNft)?;
        if holder != *seller || key != terms.object {
            return Err(RegistryError::NotAuthorized);
        }
        let entry = self.objects.get(&key).ok_or(RegistryError::UnknownObject)?;
        if entry.owner != *seller {
            return Err(RegistryError::NotAuthorized);
        }
        if self.tombstones.contains_key(&key)
            || self.retiring.contains(&key)
            || self.retirements.contains_key(&key)
        {
            return Err(RegistryError::Tombstoned);
        }
        if entry.record.content_id.kind == ContentIdKind::Public {
            return Err(RegistryError::BadRecord(
                "public content is not sold: anyone reads it already",
            ));
        }
        super::visibility::step(Visibility::Sealed, VisibilityMove::List)
            .map_err(|_| RegistryError::BadRecord("the object does not take a listing"))?;
        if let Some(preview) = &terms.preview {
            let public = !self.tombstones.contains_key(preview)
                && self
                    .objects
                    .get(preview)
                    .is_some_and(|o| o.record.content_id.kind == ContentIdKind::Public);
            if !public {
                return Err(RegistryError::BadRecord("a preview is live public content"));
            }
        }
        if let SaleMode::Board { grant_tag } = &terms.mode {
            let nonce = grant_nonce.ok_or(RegistryError::BadRecord(
                "a board listing proves its grant with the nonce",
            ))?;
            if super::grants::compute_grant_tag(nft, &nonce) != *grant_tag {
                return Err(RegistryError::Grant(GrantBudError::InvalidGrantTag));
            }
            let row = self
                .active_grant(grant_tag, epoch)
                .ok_or(RegistryError::Grant(GrantBudError::UnknownGrant))?;
            let sold = GrantPolicy::BOARD
                .with(GrantPolicy::SALE)
                .with(GrantPolicy::ONCE);
            if !row.policy.contains(sold)
                || !self.board_grants.contains_key(grant_tag)
                || self.consumptions.contains_key(grant_tag)
            {
                return Err(RegistryError::Grant(GrantBudError::PolicyNeedsBoard));
            }
        }
        self.sales.list(*seller, terms).map_err(RegistryError::Sale)
    }

    /// `BuySale`: pay into escrow and open a sale of a listed object that
    /// still stands. The visibility machine moves it from listed to granted
    /// for the buyer. A board listing's grant must still be live and
    /// unconsumed.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], [`RegistryError::Grant`] for a
    /// board grant that ended, or [`RegistryError::Sale`].
    pub fn buy_sale(
        &mut self,
        buyer: &Address,
        listing: &[u8; 32],
        encapsulated: Vec<u8>,
        epoch: u64,
    ) -> Result<([u8; 32], SaleFlow), RegistryError> {
        let offered = self
            .sales
            .listing(listing)
            .ok_or(RegistryError::Sale(SaleError::UnknownListing))?;
        if !self.objects.contains_key(&offered.object)
            || self.tombstones.contains_key(&offered.object)
        {
            return Err(RegistryError::UnknownObject);
        }
        if let SaleMode::Board { grant_tag } = &offered.mode {
            if self.active_grant(grant_tag, epoch).is_none()
                || self.consumptions.contains_key(grant_tag)
            {
                return Err(RegistryError::Grant(GrantBudError::UnknownGrant));
            }
        }
        super::visibility::step(Visibility::Listed, VisibilityMove::Purchase)
            .map_err(|_| RegistryError::BadRecord("the listing does not take a purchase"))?;
        self.sales
            .buy(*buyer, listing, encapsulated, epoch)
            .map_err(RegistryError::Sale)
    }

    /// `AnswerSale`: the seller posts the sale key under the sale's mask.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Sale`].
    pub fn answer_sale(
        &mut self,
        seller: &Address,
        sale: &[u8; 32],
        masked_key: [u8; 32],
        epoch: u64,
    ) -> Result<(), RegistryError> {
        self.sales
            .answer(seller, sale, masked_key, epoch)
            .map_err(RegistryError::Sale)
    }

    /// `DisputeSale`: the buyer reveals the seed; a wrong key refunds them
    /// and slashes the seller's bond.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Sale`], [`SaleError::KeyWasRight`] included.
    pub fn dispute_sale(
        &mut self,
        buyer: &Address,
        sale: &[u8; 32],
        seed: &[u8; 32],
        epoch: u64,
    ) -> Result<SaleFlow, RegistryError> {
        self.sales
            .dispute(buyer, sale, seed, epoch)
            .map_err(RegistryError::Sale)
    }

    /// `CloseSale`: settle a sale whose window passed; a board sale reads
    /// its grant's release reports here.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Sale`].
    pub fn close_sale(&mut self, sale: &[u8; 32], epoch: u64) -> Result<SaleFlow, RegistryError> {
        let release = self
            .sales
            .sale(sale)
            .and_then(|s| self.sales.listing(&s.listing))
            .and_then(|l| match &l.mode {
                SaleMode::Board { grant_tag } => Some(BoardRelease {
                    reports: self
                        .consumptions
                        .get(grant_tag)
                        .map_or(0, |c| c.reported.len()),
                    threshold: usize::from(BOARD_THRESHOLD),
                    live: self.active_grant(grant_tag, epoch).is_some(),
                }),
                SaleMode::Online { .. } => None,
            });
        self.sales
            .close(sale, epoch, release)
            .map_err(RegistryError::Sale)
    }

    /// `Delist`: close a listing with no sale in flight; its bond returns.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Sale`].
    pub fn delist_sale(
        &mut self,
        seller: &Address,
        listing: &[u8; 32],
    ) -> Result<SaleFlow, RegistryError> {
        self.sales
            .delist(seller, listing)
            .map_err(RegistryError::Sale)
    }

    /// The epoch step of the sale book: every sale whose window has passed is
    /// settled as `CloseSale` would, and every listing whose object or board
    /// grant is gone is closed. Returns what escrow pays out for them.
    ///
    /// Both used to stand until somebody signed for them. A sale of one atom is
    /// not worth its closing fee and a seller whose object ran out has nothing
    /// left to sell, so the book, which everybody shares, filled for good.
    pub(crate) fn sweep_sales(&mut self, epoch: u64) -> Vec<SaleFlow> {
        let mut flows: Vec<SaleFlow> = self
            .sales
            .maybe_due(epoch)
            .iter()
            .filter_map(|sale| self.close_sale(sale, epoch).ok())
            .collect();
        let mut sales = std::mem::take(&mut self.sales);
        flows.extend(sales.close_ended(|listing| {
            let object = self.objects.contains_key(&listing.object)
                && !self.tombstones.contains_key(&listing.object);
            object
                && match &listing.mode {
                    SaleMode::Board { grant_tag } => {
                        self.active_grant(grant_tag, epoch).is_some()
                            && !self.consumptions.contains_key(grant_tag)
                    }
                    SaleMode::Online { .. } => true,
                }
        }));
        self.sales = sales;
        flows
    }

    /// Return a grant only while it is live at `current_epoch`.
    #[must_use]
    pub fn active_grant(&self, grant_tag: &[u8; 32], current_epoch: u64) -> Option<&GrantRow> {
        self.grant_row(grant_tag)
            .filter(|row| row.expires_at_epoch > current_epoch)
    }

    /// View grants standing or revoked before their end.
    fn view_grant_rows(&self) -> usize {
        self.grants.len().saturating_add(self.revoked_grants.len())
    }

    /// What the next view grant locks until its last epoch.
    pub(crate) fn view_grant_deposit(&self) -> u64 {
        occupancy_floor(self.view_grant_rows(), FREE_VIEW_GRANTS, MAX_VIEW_GRANTS)
    }

    /// Whether the grant `tag` still takes a row, as a grant or as the record
    /// of its revocation.
    pub(crate) fn holds_view_grant(&self, tag: &[u8; 32]) -> bool {
        self.grants.contains_key(tag) || self.revoked_grants.contains_key(tag)
    }

    /// What setting the catalog `tag` locks. Moving a pointer adds no row.
    pub(crate) fn catalog_deposit(&self, tag: &[u8; 32]) -> u64 {
        if self.catalogs.contains_key(tag) {
            return 0;
        }
        occupancy_floor(self.catalogs.len(), FREE_CATALOGS, MAX_CATALOGS)
    }

    /// `RevokeViewGrant`: check the revealed secret against the row's lock and
    /// delete the row; holders stop serving its capsule.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Grant`] if the grant is unknown or the secret is wrong.
    pub fn revoke_view_grant(
        &mut self,
        grant_tag: &[u8; 32],
        revoke_secret: &[u8; 32],
    ) -> Result<(), RegistryError> {
        let row = self
            .grants
            .get(grant_tag)
            .ok_or(RegistryError::Grant(GrantBudError::UnknownGrant))?;
        row.verify_revocation(revoke_secret)?;
        let until = row.expires_at_epoch;
        self.grants.remove(grant_tag);
        self.revoked_grants.insert(*grant_tag, until);
        Ok(())
    }

    /// Read a stored grant row by `grant_tag`. Use [`Self::active_grant`] when
    /// an authorization decision depends on the current epoch.
    #[must_use]
    pub fn grant_row(&self, grant_tag: &[u8; 32]) -> Option<&GrantRow> {
        self.grants.get(grant_tag)
    }

    /// `SocialDelete`: atomically verify and shred every listed view-grant
    /// capsule (`grant_shreds`), then burn `nft`'s reference and tombstone the
    /// object if zero references remain. All checks run before any state write.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] if `signer` does not own `nft`, a base dependency blocks
    /// deletion, or any grant shred authorization fails verification.
    pub fn social_delete(
        &mut self,
        nft: &NftId,
        signer: &Address,
        grant_shreds: &[GrantShredAuth],
        epoch: u64,
    ) -> Result<ShredOutcome, RegistryError> {
        let (key, holder) = *self.nfts.get(nft).ok_or(RegistryError::UnknownNft)?;
        if holder != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        self.refuse_if_sale_locked(&key, epoch)?;
        let owner = self
            .objects
            .get(&key)
            .ok_or(RegistryError::UnknownObject)?
            .owner;
        let has_deps = self
            .pending_replacement_sources(&key)
            .into_iter()
            .any(|k| self.base_deps.get(&k).is_some_and(|d| !d.is_empty()));
        let nft_count = self.objects.get(&key).map_or(0, |o| o.references.len());
        if nft_count <= 1 && has_deps {
            return Err(RegistryError::HasDependents);
        }
        if nft_count <= 1 && !has_deps && owner != *signer {
            return Err(RegistryError::NotAuthorized);
        }

        // What the burn below would refuse, before a grant is shredded.
        if self.is_burning(nft) {
            return Err(RegistryError::Retire("the NFT is already burning"));
        }
        if owner == *signer
            && self.owner_nfts_on(&key) <= 1
            && !self.retiring.contains(&key)
            && self.removal(&key) == Removal::HasOwnDependents
        {
            return Err(RegistryError::HasDependents);
        }

        let mut seen = BTreeSet::new();
        for auth in grant_shreds {
            if !seen.insert(auth.grant_tag) {
                return Err(RegistryError::Grant(GrantBudError::DuplicateOrRevokedTag));
            }
            let row = self
                .grants
                .get(&auth.grant_tag)
                .ok_or(RegistryError::Grant(GrantBudError::UnknownGrant))?;
            row.verify_revocation(&auth.revoke_secret)?;
        }

        for auth in grant_shreds {
            if let Some(row) = self.grants.remove(&auth.grant_tag) {
                self.revoked_grants
                    .insert(auth.grant_tag, row.expires_at_epoch);
            }
        }
        let object_deleted = self.burn_reference(nft, signer, epoch)?;
        Ok(ShredOutcome {
            object: key,
            grants_shredded: grant_shreds.len(),
            object_deleted,
        })
    }

    /// `Takedown`: governance takes public content down after a passed
    /// two-lane vote with LDF finality. From now on its content id is refused
    /// at registration, whoever uploads it. Every object holding it with no
    /// dependent is deleted now; one other objects stand on is kept for them,
    /// refused as a new base, and deleted when its last dependent is gone.
    /// Sealed content never enters the public index and cannot be targeted.
    /// Returns the objects deleted now and those left retiring.
    pub fn takedown(
        &mut self,
        public_digest: &[u8; 32],
        epoch: u64,
    ) -> (Vec<ObjectKey>, Vec<ObjectKey>) {
        self.takedowns.insert(*public_digest);
        let mut keys: Vec<ObjectKey> = self.public_index.candidates(public_digest).to_vec();
        keys.extend(
            self.objects
                .iter()
                .filter(|(_, o)| {
                    o.record.content_id.kind == ContentIdKind::Public
                        && o.record.content_id.digest == *public_digest
                })
                .map(|(k, _)| *k),
        );
        keys.sort_unstable();
        keys.dedup();
        let mut deleted = Vec::new();
        let mut retiring = Vec::new();
        for key in keys {
            if !self.objects.contains_key(&key) {
                continue;
            }
            if self.has_dependents(&key) {
                self.retiring.insert(key);
                retiring.push(key);
            } else {
                self.delete(&key, epoch, TombstoneKind::Takedown);
                deleted.push(key);
            }
        }
        (deleted, retiring)
    }

    /// Resolve `key` to the live leaf [`ObjectKey`] and [`ObjectEntry`] that
    /// carries future custody/renewal lifetime across finalized and pending
    /// `ReplaceObject` hops.
    #[must_use]
    fn resolve_renewal_target(&self, key: &ObjectKey) -> Option<(ObjectKey, &ObjectEntry)> {
        let (live_key, _) = self.resolve_live_object(key)?;
        let target_key = self.pending_replacement_leaf(&live_key);
        self.objects
            .get(&target_key)
            .map(|obj| (target_key, &**obj))
    }

    /// `RenewObject`: anyone may extend the paid lifetime.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`] or [`RegistryError::BadLifetime`].
    pub fn renew(&mut self, key: &ObjectKey, extra_epochs: u64) -> Result<u64, RegistryError> {
        // The whole price is computed first: a refused renewal changes
        // nothing, neither the object nor any base.
        self.renewal_fee(key, extra_epochs)?;
        let (target_key, _) = self
            .resolve_renewal_target(key)
            .ok_or(RegistryError::UnknownObject)?;
        let fees = self.fees_now();
        let new_expires = self
            .objects
            .get(&target_key)
            .ok_or(RegistryError::UnknownObject)?
            .expires_at
            .checked_add(extra_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        self.close_stream(&target_key);
        let obj = self
            .objects
            .get_mut(&target_key)
            .ok_or(RegistryError::UnknownObject)?;
        if obj.endowment.fee_record.user_physical_bytes > 0 {
            let fee = renewal_fee_epochs(
                obj.endowment.fee_record.user_physical_bytes,
                extra_epochs,
                &fees,
            )
            .map_err(fee_error)?;
            // A renewal has no gateway.
            obj.endowment.deposit(FeeSplit::without_gateway(fee));
        }
        obj.expires_at = new_expires;
        self.open_stream(&target_key);
        self.local
            .expiry
            .entry(new_expires)
            .or_default()
            .insert(target_key);
        // A base outlives what stands on it: a renewed derivative extends
        // each of its bases, and what videos among them lean on, to its own
        // new end.
        for base in self.ending_before(&self.bases_of(&target_key), new_expires) {
            self.bond_base_lifetime(&base, new_expires);
        }
        if let Some(parity) = self.outer(&target_key).map(|o| o.object) {
            self.bond_base_lifetime(&parity, new_expires);
        }
        Ok(new_expires)
    }

    /// `ReplaceObject`: propose a second representation of the
    /// same content under the canonical attested transaction encoding.
    ///
    /// A public proposal comes from a Full holder of the old placement;
    /// sealed content additionally requires its owner. Three distinct Full
    /// holders of the old placement attest the identical `ContentId`. The new
    /// object is placed by rule like any registration. References move at
    /// proposal, but the old custody and its endowment stay until the new
    /// placement is acknowledged. The old commitment then remains as a
    /// finalized redirect instead of becoming a deletion tombstone.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if the object, authorization, record, or attestations are invalid.
    pub fn replace_object(
        &mut self,
        proposer: (Address, u64),
        old_key: &ObjectKey,
        new_record: ObjectRecord,
        attestations: &[super::replace::ReplaceAttestation],
        (chain_id, epoch, validator_keys, schemes): (
            u64,
            u64,
            &BTreeMap<Address, Vec<u8>>,
            &crate::crypto::scheme::SchemeStatusRegistry,
        ),
    ) -> Result<ObjectKey, RegistryError> {
        let (sender, proposer_stake) = proposer;
        if self.tombstones.contains_key(old_key) {
            return Err(RegistryError::Tombstoned);
        }
        self.refuse_if_sale_locked(old_key, epoch)?;
        // A map names the commitments and the byte ranges it stands on: no
        // other representation takes the place of either side of it.
        if self.maps.contains_key(old_key) || self.has_map_dependent(old_key) {
            return Err(RegistryError::BadBase(
                "a map and what it stands on are never replaced",
            ));
        }
        self.refuse_parity(old_key)?;
        if self.volume(old_key).is_some() {
            return Err(RegistryError::BadRecord(
                "a volume is compacted, not replaced",
            ));
        }
        let old_entry = self
            .objects
            .get(old_key)
            .ok_or(RegistryError::UnknownObject)?
            .clone();
        if self.replacements.get(old_key).is_some_and(|r| !r.finalized) {
            return Err(RegistryError::BadReplacement(
                super::replace::ReplaceError::ReplacementAlreadyPending,
            ));
        }
        // Who may propose is settled before the placement is worked out: that
        // ranks the directory for each segment, and anyone can sign this.
        let view = self.view(&old_entry);
        let full = |h: &Address| {
            view.as_ref().is_some_and(|v| {
                v.directory
                    .get_custodian(h)
                    .is_some_and(|c| c.class == Class::Full)
            })
        };
        let may_propose = if old_entry.record.content_id.kind == ContentIdKind::Sealed {
            sender == old_entry.owner
        } else {
            full(&sender)
        };
        if !may_propose {
            return Err(RegistryError::NotAuthorized);
        }
        let pg_full: BTreeSet<Address> = view
            .as_ref()
            .map(|v| v.first_holders().into_iter().filter(|h| full(h)).collect())
            .unwrap_or_default();
        if old_entry.record.content_id.kind != ContentIdKind::Sealed && !pg_full.contains(&sender) {
            return Err(RegistryError::NotAuthorized);
        }
        super::replace::admit_object_replacement(
            chain_id,
            (&sender, &old_entry.owner, proposer_stake),
            (&old_entry.record, &new_record),
            (&pg_full, validator_keys),
            attestations,
            schemes,
        )
        .map_err(RegistryError::BadReplacement)?;

        let new_key = new_record.commitment;
        check_record(&new_record, &self.params, epoch)?;
        self.check_holders()?;
        if self.tombstones.contains_key(&new_key)
            || self.objects.contains_key(&new_key)
            || self.replacements.contains_key(&new_key)
        {
            return Err(RegistryError::BadReplacement(
                super::replace::ReplaceError::CommitmentAlreadyLive,
            ));
        }

        // A replacement keeps its base, stands alone, or, off a retiring
        // base, moves onto the successor: a rebase.
        let old_base = old_entry.record.reference.base;
        let new_base = new_record.reference.base;
        let retiring_base =
            old_base.filter(|b| self.retirements.contains_key(b) && new_base != old_base);
        if new_base != old_base {
            if let Some(nb) = &new_base {
                if retiring_base.is_none() {
                    return Err(RegistryError::BadBase(
                        "a replacement keeps its base unless that base retires",
                    ));
                }
                self.check_base(&old_entry.owner, &new_record, nb, true)?;
            }
        }
        let expires_at = old_entry.expires_at.max(epoch.saturating_add(1));
        let remaining_epochs = expires_at.saturating_sub(epoch).max(1);
        let fee_record = self.billed(&new_record);
        let new_fee = storage_fee_for_epochs(
            fee_record.user_physical_bytes,
            remaining_epochs,
            &self.fees_now(),
        )
        .map_err(|_| RegistryError::BadLifetime)?;
        let endowment = ObjectEndowment::new(fee_record, self.split_fee(new_fee));
        // A rebase is paid from the retiring base's unspent endowment
        // ([`Self::replacement_fee`] charges the sender only the rest).
        if let Some(x) = &retiring_base {
            let covered = self.rebase_cover(x, new_fee);
            self.close_stream(x);
            if let Some(entry) = self.objects.get_mut(x) {
                entry.endowment.remaining_balance =
                    entry.endowment.remaining_balance.saturating_sub(covered);
            }
            self.open_stream(x);
        }
        let references = old_entry.references.clone();
        for nft in &references {
            if let Some((_, holder)) = self.nfts.get(nft).copied() {
                self.nfts.insert(*nft, (new_key, holder));
            }
        }
        let content = old_entry.record.content_id;
        let new_object_len = new_record.object_len;
        let custody = self.new_custody(&new_record, epoch);
        self.insert_object(
            new_key,
            ObjectEntry {
                record: new_record,
                owner: old_entry.owner,
                references,
                expires_at,
                custody,
                endowment,
                custody_confirmed: false,
            },
        );
        if let Some(old) = self.objects.get_mut(old_key) {
            old.references.clear();
        }
        if new_base != old_base {
            if let Some(nb) = new_base {
                self.base_deps.entry(nb).or_default().insert(new_key);
                self.bond_base_lifetime(&nb, expires_at);
            }
        }
        if let Some(x) = retiring_base {
            if let Some(ret) = self.retirements.get_mut(&x) {
                ret.rebases.push(Rebase {
                    old: *old_key,
                    new: new_key,
                    settled_at: None,
                });
            }
        }
        if let Some(entry) = self.objects.get(&new_key) {
            index_entry(&mut self.sketch_index, &new_key, entry);
        }
        self.replacements.insert(
            *old_key,
            Replacement {
                new: new_key,
                proposer: sender,
                content,
                old_object_len: old_entry.record.object_len,
                new_object_len,
                proposed_at: epoch,
                finalized: false,
            },
        );
        Ok(new_key)
    }

    /// The fee a replacement of `old` by `new_record` costs at `epoch`: the
    /// rule's widest base over the old object's remaining lifetime.
    ///
    /// # Errors
    ///
    /// [`RegistryError::FeeOverflow`] when the price does not fit.
    pub fn replacement_fee(
        &self,
        old: &ObjectKey,
        new_record: &ObjectRecord,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        let Some(old_entry) = self.objects.get(old) else {
            return Ok(0);
        };
        let expires_at = old_entry.expires_at.max(epoch.saturating_add(1));
        let remaining_epochs = expires_at.saturating_sub(epoch).max(1);
        let fee = self.registration_fee(new_record, remaining_epochs)?;
        // A rebase off a retiring base is paid from that base's endowment.
        match old_entry
            .record
            .reference
            .base
            .filter(|b| self.retirements.contains_key(b) && new_record.reference.base != Some(*b))
        {
            Some(x) => Ok(fee.saturating_sub(self.rebase_cover(&x, fee))),
            None => Ok(fee),
        }
    }

    /// What of a rebase's `fee` the retiring base `x`'s unspent endowment
    /// covers.
    fn rebase_cover(&self, x: &ObjectKey, fee: u64) -> u64 {
        self.objects.get(x).map_or(0, |e| self.unspent(e).min(fee))
    }

    /// Expire every object and unlinkable view grant past its paid lifetime.
    /// Returns the deleted object keys.
    pub fn expire(&mut self, epoch: u64) -> Vec<ObjectKey> {
        let expired_grants: Vec<[u8; 32]> = self
            .grants
            .iter()
            .filter(|(_, g)| g.expires_at_epoch <= epoch)
            .map(|(tag, _)| *tag)
            .collect();
        // An expired grant needs no record: its own expiry refuses it.
        for tag in expired_grants {
            self.grants.remove(&tag);
        }
        // A revocation record is kept only until the grant would have ended.
        self.revoked_grants.retain(|_, until| *until > epoch);
        // A board grant's members are kept while the grant lives or while
        // its consumption still owes reports or a refund.
        let (grants, consumptions) = (&self.grants, &self.consumptions);
        self.board_grants
            .retain(|tag, _| grants.contains_key(tag) || consumptions.contains_key(tag));
        // Deletions and expiries keep their tombstone for the retention time;
        // a takedown keeps its own.
        let ttl = self.params.tombstone_ttl_epochs();
        self.tombstones.retain(|_, t| {
            t.kind == TombstoneKind::Takedown || t.epoch.saturating_add(ttl) > epoch
        });
        self.declines.retain(|_, until| *until >= epoch);
        let due = self.due_for_expiry(epoch);
        // Expiry is not an acknowledgement barrier: pending old objects were
        // excluded from `due`. If their new object is due, `delete(new)`
        // removes both sides and the redirect; otherwise the old shares stay
        // until every new share is acknowledged.
        for k in &due {
            self.delete(k, epoch, TombstoneKind::Expired);
        }
        self.drop_dead_pointers();
        // A paid view receipt authorizes one decode and is otherwise dead
        // weight in the state root and the snapshot. Drop the ones past the
        // retention window, and the ones whose object is gone, so the map is
        // bounded by the window and the live objects instead of by every
        // receipt ever paid.
        let stale_paid_views: Vec<[u8; 32]> = self
            .paid_views
            .iter()
            .filter(|(_, rec)| {
                rec.paid_at_epoch
                    .saturating_add(self.params.paid_view_retention_epochs())
                    < epoch
                    || !self.objects.contains_key(&rec.object)
            })
            .map(|(receipt_id, _)| *receipt_id)
            .collect();
        for receipt_id in stale_paid_views {
            let Some(rec) = self.paid_views.remove(&receipt_id) else {
                continue;
            };
            if let Some(ids) = self.local.paid_views_by_object.get_mut(&rec.object) {
                ids.remove(&receipt_id);
                if ids.is_empty() {
                    self.local.paid_views_by_object.remove(&rec.object);
                }
            }
        }
        due
    }

    /// The objects past their paid lifetime at `epoch`, in key order, read
    /// from the expiry index alone: the work follows what is due, not the
    /// object count. An object others still stand on is skipped and tried
    /// again next epoch (its bases are bonded to outlive it, so this is a
    /// broken invariant and the object is kept, never dropped from under
    /// its dependents).
    fn due_for_expiry(&mut self, epoch: u64) -> Vec<ObjectKey> {
        let mut candidates: BTreeSet<ObjectKey> = BTreeSet::new();
        while let Some(entry) = self.local.expiry.first_entry() {
            if *entry.key() >= epoch {
                break;
            }
            candidates.extend(entry.remove());
        }
        let mut due = Vec::new();
        for key in candidates {
            let Some(obj) = self.objects.get(&key) else {
                continue;
            };
            if obj.expires_at >= epoch {
                // Renewed or bonded since it was indexed.
                let at = obj.expires_at;
                self.local.expiry.entry(at).or_default().insert(key);
                continue;
            }
            let pending_replacement = self.replacements.get(&key).is_some_and(|r| !r.finalized);
            let stood_on = self.base_deps.get(&key).is_some_and(|d| !d.is_empty());
            // A parity object goes when its data object does, not before.
            if pending_replacement || stood_on || self.outer_of(&key).is_some() {
                self.local.expiry.entry(epoch).or_default().insert(key);
                continue;
            }
            due.push(key);
        }
        due
    }

    /// `DeclineContent`: a validator refuses shares of `content`. Every
    /// share it holds of an object with that content is renewed elsewhere
    /// without penalty, and no renewal picks it for the decline time. A
    /// validator holds at most the chain's number of declines at once.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`] for an account no directory names, or
    /// [`RegistryError::DeclineLimit`] when the validator already holds as
    /// many declines as the chain allows.
    pub fn decline(
        &mut self,
        validator: Address,
        content: &ContentId,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        // Shares go to custodians: of this epoch's directory, or of one an
        // object was placed under. Anyone else has no share to refuse, and
        // would fill the table and make the chain read every object for it.
        if !std::iter::once(&self.directory)
            .chain(self.snapshots.values())
            .any(|d| d.index_of(&validator).is_some())
        {
            return Err(RegistryError::NotAuthorized);
        }
        let key = (content.digest, validator);
        let until = epoch.saturating_add(self.params.decline_epochs());
        if self.declines.get(&key) == Some(&until) {
            // Said in this epoch already: its shares were handed on then, and
            // none were drawn for it since.
            return Ok(());
        }
        if !self.declines.contains_key(&key) {
            let held = self
                .declines
                .iter()
                .filter(|((_, v), until)| *v == validator && **until >= epoch)
                .count();
            let cap = usize::try_from(self.params.retention.max_declines_per_validator)
                .unwrap_or(usize::MAX);
            if held >= cap {
                return Err(RegistryError::DeclineLimit);
            }
        }
        self.declines.insert(key, until);
        let keys: Vec<ObjectKey> = self
            .objects
            .iter()
            .filter(|(_, o)| o.record.content_id.digest == content.digest)
            .filter(|(_, o)| {
                self.view(o)
                    .is_some_and(|v| !v.segments_held_by(&BTreeSet::from([validator])).is_empty())
            })
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            self.set_flag(&key, validator, Some(HolderFlag::Lost { since: epoch }));
            self.renew_object(&key, epoch);
        }
        Ok(())
    }

    /// Set `validator`'s declared custody quota in bytes.
    #[cfg(test)]
    pub fn set_validator_quota(&mut self, validator: Address, quota_bytes: u64) {
        self.validator_quotas.insert(validator, quota_bytes);
    }

    /// Read `validator`'s declared custody quota in bytes.
    #[must_use]
    pub fn validator_quota(&self, validator: &Address) -> u64 {
        self.validator_quotas.get(validator).copied().unwrap_or(0)
    }

    /// Look up a live `ObjectKey` indexed under a public content digest:
    /// the first candidate whose custody fully stands, else the first
    /// candidate at all. A caller that must bind to exact bytes verifies
    /// the commitment itself over [`Self::public_candidates`] - the index
    /// never judges bytes it cannot see.
    #[must_use]
    pub fn public_object(&self, public_digest: &[u8; 32]) -> Option<ObjectKey> {
        let row = self.public_candidates(public_digest);
        row.iter()
            .find(|key| self.objects.get(*key).is_some_and(|o| o.custody_stands()))
            .or_else(|| row.first())
            .copied()
    }

    /// Every candidate standing for a public content digest, in canonical
    /// order. Readers verify in order and take the one whose commitment
    /// opens; a squatting candidate costs a lookup, never the content.
    #[must_use]
    pub fn public_candidates(&self, public_digest: &[u8; 32]) -> &[ObjectKey] {
        if self.takedowns.contains(public_digest) {
            return &[];
        }
        self.public_index.candidates(public_digest)
    }

    /// Who registered the content behind `content`, when that answer is
    /// unambiguous: every live custody-confirmed object standing for the
    /// content's public digest (or registered under the digest as its
    /// commitment) has the same owner. `None` when no confirmed object
    /// stands for it; `Some(Err(()))` when two owners claim it.
    #[must_use]
    pub fn confirmed_owner_of_content(&self, content: &ContentId) -> Option<Result<Address, ()>> {
        let mut owner: Option<Address> = None;
        let direct = std::iter::once(&content.digest);
        for key in direct.chain(self.public_index.candidates(&content.digest).iter()) {
            let Some(entry) = self.objects.get(key) else {
                continue;
            };
            if !entry.custody_confirmed || entry.record.content_id.digest != content.digest {
                continue;
            }
            match owner {
                None => owner = Some(entry.owner),
                Some(seen) if seen == entry.owner => {}
                Some(_) => return Some(Err(())),
            }
        }
        owner.map(Ok)
    }

    /// Test door: record `record` under `owner` as an object whose custody is
    /// already confirmed, and admit a public object to the dedup index. It
    /// skips placement and fees, so it exists only in test builds.
    #[cfg(test)]
    pub(crate) fn insert_confirmed_object_for_test(
        &mut self,
        owner: Address,
        record: ObjectRecord,
        expires_at: u64,
    ) -> ObjectKey {
        let key = record.commitment;
        let public =
            (record.content_id.kind == ContentIdKind::Public).then_some(record.content_id.digest);
        self.insert_object(
            key,
            ObjectEntry {
                record,
                owner,
                references: BTreeSet::new(),
                expires_at,
                custody: Custody::default(),
                endowment: ObjectEndowment::default(),
                custody_confirmed: true,
            },
        );
        if let Some(digest) = public {
            self.admit_public_candidate(digest, key);
        }
        if let Some(entry) = self.objects.get(&key) {
            index_entry(&mut self.sketch_index, &key, entry);
        }
        key
    }

    /// Whether `key` has been deleted and recorded in the tombstone map.
    #[must_use]
    pub fn is_tombstoned(&self, key: &ObjectKey) -> bool {
        self.tombstones.contains_key(key)
    }

    /// Mark `holder` as leaving every share it has of `key`. Under rule 2 a
    /// holder in good order keeps its shares, answers for them and is paid
    /// until their new holders acknowledge; under rule 1, or when it does not
    /// serve what it was given, it is lost and its shares are rebuilt.
    fn release_holder(&mut self, key: &ObjectKey, holder: Address, serving: bool, epoch: u64) {
        let Some(obj) = self.objects.get(key) else {
            return;
        };
        let good = obj.custody.uneven.is_some() && serving && obj.custody.serves(&holder);
        let flag = match obj.custody.flag(&holder) {
            Some(leaving @ HolderFlag::Releasing { .. }) if good => leaving,
            _ if good => HolderFlag::Releasing {
                since: epoch,
                unseen: None,
            },
            _ => HolderFlag::Lost { since: epoch },
        };
        self.set_flag(key, holder, Some(flag));
    }

    /// `ReleaseShares`: `holder` voluntarily gives up its share of `segment`
    /// of `key` (or every share of `key` when `None`) and lowers its declared
    /// quota by `lower_quota_bytes`, without slash or penalty. The released
    /// shares are renewed elsewhere at once.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`].
    pub fn release_shares(
        &mut self,
        holder: &Address,
        key: &ObjectKey,
        segment: Option<u64>,
        lower_quota_bytes: u64,
        epoch: u64,
    ) -> Result<usize, RegistryError> {
        let obj = self.objects.get(key).ok_or(RegistryError::UnknownObject)?;
        // Any account can sign this, and reading an object's shares ranks the
        // directory for each segment: one segment is read alone, a holder that
        // gave up everything already has nothing more to give, and a stranger
        // is answered without a walk.
        let released: Vec<LiveShare> = match (self.view(obj), segment) {
            (Some(view), Some(want)) if view.may_hold(holder) => view
                .live_shares(want)
                .into_iter()
                .filter(|s| s.share.validator == *holder)
                .collect(),
            (Some(view), None) if !obj.custody.is_lost(holder) => view.holder_shares(holder),
            _ => Vec::new(),
        };
        let waits = |share: &LiveShare| {
            obj.custody
                .renewals
                .iter()
                .any(|r| !r.acked && r.segment == share.segment && r.replaces == *holder)
        };
        // A share whose renewal waits is given up already: a second renewal
        // of it would only spend the segment's symbol space.
        let unrenewed: Vec<LiveShare> = released.iter().filter(|s| !waits(s)).copied().collect();
        match segment {
            None if !released.is_empty() => {
                let serving = released.iter().all(|s| s.acked);
                self.release_holder(key, *holder, serving, epoch);
                self.renew_object(key, epoch);
            }
            _ => {
                for share in &unrenewed {
                    self.renew_share(key, share, epoch);
                }
            }
        }
        // Only a declared quota is lowered: a row for whoever asks would grow
        // the rooted table for the price of a transaction.
        if let Some(quota) = self.validator_quotas.get_mut(holder) {
            *quota = quota.saturating_sub(lower_quota_bytes);
        }
        Ok(released.len())
    }

    /// `CustodyAck`: the holder confirms it keeps its shares of `key`: its
    /// first-placement shares (its bit in the bitmap) and every renewal
    /// assigned to it. Returns how many renewals and placements it
    /// confirmed. A lost holder does not come back by acknowledging; it
    /// reclaims.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], or a record not placed yet.
    pub fn ack(&mut self, key: &ObjectKey, holder: &Address) -> Result<usize, RegistryError> {
        let (bit, first_holder, renewals) = {
            let obj = self.objects.get(key).ok_or(RegistryError::UnknownObject)?;
            let view = self
                .view(obj)
                .ok_or(RegistryError::BadRecord("the placement is not drawn yet"))?;
            let index = view.directory.index_of(holder);
            let first_holder = index.is_some_and(|i| !obj.custody.acked(i))
                && !obj.custody.is_lost(holder)
                && view.first_holds(holder);
            let renewals: Vec<usize> = obj
                .custody
                .renewals
                .iter()
                .enumerate()
                .filter(|(_, r)| r.share.validator == *holder && !r.acked)
                .map(|(i, _)| i)
                .collect();
            // Rule 2 acknowledges first shares by the epoch
            // ([`Self::ack_epoch`]), not one object at a time.
            (
                index,
                first_holder && obj.custody.uneven.is_none(),
                renewals,
            )
        };
        let moved = self.moves_of(key, &renewals);
        let mut n = 0;
        let mut back = false;
        if let Some(obj) = self.objects.get_mut(key) {
            if first_holder && !obj.custody.is_lost(holder) {
                if let Some(i) = bit.filter(|i| !obj.custody.acked(*i)) {
                    obj.custody.set_acked(i);
                    n += 1;
                }
            }
            let took_renewal = !renewals.is_empty();
            let mut taken: BTreeSet<(u64, u32)> = BTreeSet::new();
            for i in &renewals {
                if let Some(r) = obj.custody.renewals.get_mut(*i) {
                    r.acked = true;
                    n += 1;
                    if r.same_symbols {
                        taken.insert((r.segment, r.share.first_esi));
                    }
                }
            }
            // The same symbols changed hands again: the earlier renewal of
            // them says nothing any more, so an object never keeps more
            // renewals than it has shares.
            if !taken.is_empty() {
                let mut at = 0usize;
                obj.custody.renewals.retain(|r| {
                    let new = renewals.contains(&at);
                    at += 1;
                    new || !r.acked || !taken.contains(&(r.segment, r.share.first_esi))
                });
            }
            // A holder gone from this object that takes a renewal holds a
            // share again.
            back = took_renewal && obj.custody.is_gone(holder);
        }
        if back {
            self.set_flag(key, *holder, None);
        }
        for (parties, bytes) in moved {
            self.move_share(key, parties, bytes);
        }
        if n > 0 {
            self.settle_lost(key);
            self.note_unsettled(key);
            self.confirm(key);
        }
        Ok(n)
    }

    /// The pay the acknowledgment of `renewals` of `key` moves: from whom,
    /// to whom, by whose repair, and how many bytes.
    fn moves_of(
        &self,
        key: &ObjectKey,
        renewals: &[usize],
    ) -> Vec<((Address, Address, Address), u64)> {
        let Some(obj) = self.objects.get(key) else {
            return Vec::new();
        };
        let Some(view) = self.view(obj).filter(|_| obj.custody.uneven.is_some()) else {
            return Vec::new();
        };
        let size = u64::from(obj.record.profile.symbol_size);
        renewals
            .iter()
            .filter_map(|i| obj.custody.renewals.get(*i))
            .filter_map(|r| {
                let from = view
                    .live_shares(r.segment)
                    .into_iter()
                    .find(|s| r.stands_for(&s.share))?;
                Some((
                    (from.share.validator, r.share.validator, r.repairer),
                    u64::from(r.share.symbols).saturating_mul(size),
                ))
            })
            .collect()
    }

    /// Note that every first holder of `key` has its shares, once it does.
    /// The object then carries its content: it enters the public dedup
    /// index, and an object it replaces lets its custody go.
    fn confirm(&mut self, key: &ObjectKey) {
        let complete = self.first_placement_complete(key);
        if complete {
            if let Some(obj) = self.objects.get_mut(key) {
                obj.custody_confirmed = true;
            }
        }
        // Parity is nobody's content.
        let content = self.outer_of(key).is_none();
        let public_digest = self.objects.get(key).and_then(|obj| {
            (content && obj.record.content_id.kind == ContentIdKind::Public)
                .then_some(obj.record.content_id.digest)
        });
        // The new object carries the content from here on, so it enters the
        // public dedup index and any replaced object may let its custody go.
        if complete && self.objects.get(key).is_some_and(|o| o.custody_stands()) {
            if let Some(digest) = public_digest {
                self.admit_public_candidate(digest, *key);
            }
            self.release_replaced(key);
        }
    }

    /// Whether `ack` would confirm at least one share of `holder` in `key`:
    /// an unacknowledged first-placement share of a holder that is not lost,
    /// or an unacknowledged renewal assigned to it.
    #[must_use]
    pub(crate) fn ack_would_confirm(&self, key: &ObjectKey, holder: &Address) -> bool {
        let Some(obj) = self.objects.get(key) else {
            return false;
        };
        let Some(view) = self.view(obj) else {
            return false;
        };
        let first = view.directory.index_of(holder).is_some_and(|i| {
            obj.custody.uneven.is_none()
                && !obj.custody.is_lost(holder)
                && !obj.custody.acked(i)
                && view.first_holds(holder)
        });
        first
            || obj
                .custody
                .renewals
                .iter()
                .any(|r| r.share.validator == *holder && !r.acked)
    }

    /// The objects whose custody asks something of `holder`, in key order:
    /// those it is lost in, where it may reclaim, and those with a share it
    /// has not acknowledged. A node-local query for the duty planner; no
    /// consensus path reads it.
    #[must_use]
    pub fn duty_objects(&self, holder: &Address) -> (Vec<ObjectKey>, Vec<ObjectKey>) {
        let mut lost = Vec::new();
        let mut unacked = Vec::new();
        for (key, obj) in self.objects_to_watch() {
            if obj.custody.placement.is_none() {
                continue;
            }
            if obj.custody.is_lost(holder) {
                // A holder lost everywhere comes back everywhere
                // ([`Self::reclaim_holder`]).
                if obj.custody.uneven.is_some() && self.is_lost_everywhere(holder) {
                    continue;
                }
                lost.push(*key);
            } else if self.ack_would_confirm(key, holder) {
                unacked.push(*key);
            }
        }
        (lost, unacked)
    }

    /// The objects whose custody may ask something of a holder: every rule 1
    /// object, and the rule 2 objects with a loss, a leaver or a renewal
    /// waiting, in key order.
    fn objects_to_watch(&self) -> impl Iterator<Item = (&ObjectKey, &ObjectEntry)> {
        let keys: BTreeSet<&ObjectKey> = self
            .local
            .places
            .rule_1
            .iter()
            .chain(&self.local.places.unsettled)
            .collect();
        keys.into_iter()
            .filter_map(|k| self.objects.get(k).map(|entry| (k, &**entry)))
    }

    /// The rule 1 objects, which the per-object epoch steps walk. A chain
    /// born with rule 2 has none.
    fn rule_1_objects(&self) -> impl Iterator<Item = (&ObjectKey, &ObjectEntry)> {
        self.local
            .places
            .rule_1
            .iter()
            .filter_map(|k| self.objects.get(k).map(|entry| (k, &**entry)))
    }

    /// `CustodyAckBatch`: [`BudRegistry::ack`] over each of `objects`, all
    /// or nothing. The keys are strictly ascending, 1 to
    /// [`MAX_ACK_BATCH`] of them, and every one confirms a share of
    /// `holder`; the batch is checked whole before any entry is applied.
    /// Returns the shares confirmed.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadAckBatch`] for the shape,
    /// [`RegistryError::AckConfirmsNothing`] naming the first entry that
    /// confirms nothing. The registry is unchanged on either.
    pub fn ack_batch(
        &mut self,
        objects: &[ObjectKey],
        holder: &Address,
    ) -> Result<usize, RegistryError> {
        if objects.is_empty() {
            return Err(RegistryError::BadAckBatch("an empty batch"));
        }
        if objects.len() > MAX_ACK_BATCH {
            return Err(RegistryError::BadAckBatch(
                "more objects than a batch takes",
            ));
        }
        if objects.windows(2).any(|w| match w {
            [a, b] => a >= b,
            _ => false,
        }) {
            return Err(RegistryError::BadAckBatch(
                "the objects are not strictly ascending",
            ));
        }
        if let Some(object) = objects
            .iter()
            .find(|key| !self.ack_would_confirm(key, holder))
        {
            return Err(RegistryError::AckConfirmsNothing { object: *object });
        }
        let mut confirmed = 0usize;
        for key in objects {
            confirmed = confirmed.saturating_add(self.ack(key, holder)?);
        }
        Ok(confirmed)
    }

    /// Whether every first-placement holder of `key` acknowledged, or was
    /// replaced by acknowledged renewals.
    fn first_placement_complete(&self, key: &ObjectKey) -> bool {
        let Some(obj) = self.objects.get(key) else {
            return false;
        };
        let Some(view) = self.view(obj) else {
            return false;
        };
        let live = view.holder_symbols();
        view.first_holders()
            .iter()
            .all(|h| view.first_acked(h) || !live.contains_key(h))
    }

    /// Mark gone every lost holder of `key` that no longer holds a live
    /// share: every share it had was renewed and acknowledged. Its audits
    /// end; the mark keeps the object's next renewals off it while a
    /// validator in good standing can take them.
    fn settle_lost(&mut self, key: &ObjectKey) {
        let gone: Vec<(Address, u64)> = {
            let Some(obj) = self.objects.get(key) else {
                return;
            };
            let Some(view) = self.view(obj) else {
                return;
            };
            let live = view.holder_symbols();
            obj.custody
                .flags
                .iter()
                .filter_map(|(h, f)| match f {
                    HolderFlag::Lost { since } | HolderFlag::Releasing { since, .. }
                        if !live.contains_key(h) =>
                    {
                        Some((*h, *since))
                    }
                    _ => None,
                })
                .collect()
        };
        for (h, since) in gone {
            self.set_flag(key, h, Some(HolderFlag::Gone { since }));
        }
    }

    /// The segments of `key` with a renewal waiting for its new holder.
    #[must_use]
    pub fn repairs_due(&self, key: &ObjectKey) -> Vec<u64> {
        let Some(obj) = self.objects.get(key) else {
            return Vec::new();
        };
        obj.custody
            .renewals
            .iter()
            .filter(|r| !r.acked)
            .map(|r| r.segment)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// The renewals assigned to `holder` and not acknowledged yet, with
    /// their objects: what the holder waits to receive.
    #[must_use]
    #[cfg(test)]
    pub fn renewals_for(&self, holder: &Address) -> Vec<(ObjectKey, Renewal)> {
        let mut out = Vec::new();
        for (key, obj) in self.objects.iter() {
            for r in &obj.custody.renewals {
                if !r.acked && (r.share.validator == *holder || r.repairer == *holder) {
                    out.push((*key, *r));
                }
            }
        }
        out
    }

    /// Every renewal not acknowledged yet, with its object, in object key
    /// order: what some repairer still owes. The repairer at a height is
    /// the duty planner's `repairer_for`, which moves past the one the
    /// renewal names every 20 blocks.
    #[must_use]
    pub fn open_renewals(&self) -> Vec<(ObjectKey, Renewal)> {
        self.objects_to_watch()
            .flat_map(|(key, obj)| {
                obj.custody
                    .renewals
                    .iter()
                    .filter(|r| !r.acked)
                    .map(move |r| (*key, *r))
            })
            .collect()
    }

    /// The epoch step, at the boundary after the epoch index moved: install
    /// the directory and the epoch's seeds, close the audit windows that
    /// ended, turn holders unseen past their loss time into losses, renew
    /// lost shares, draw the placements that are due, pay the epoch's
    /// custody rewards and draw this epoch's audits. `selection_seed` is the
    /// HCLE epoch seed every holder, successor and board draw uses;
    /// `challenge_seed` is the seed audits and reclaim challenges use.
    pub fn begin_epoch(
        &mut self,
        epoch: u64,
        selection_seed: [u8; 32],
        challenge_seed: [u8; 32],
        directory: Directory,
    ) {
        // The root open retirements prove records against: the registry as
        // the last block before this step committed it.
        let opening_root = (!self.retirements.is_empty()).then(|| self.state_root());
        self.epoch = epoch;
        self.epoch_seed = challenge_seed;
        self.selection_seed = selection_seed;
        // A holder lost everywhere is given nothing new until it is back.
        self.directory = directory.without(&self.book.lost);
        self.close_windows(epoch);
        let again = self.close_sampled_windows(epoch);
        self.sales.sweep_locks(epoch);
        self.settle_due(epoch);
        self.mark_losses(epoch);
        self.lose_the_unseen(epoch);
        self.renew_all(epoch);
        self.sweep_lost(epoch);
        self.renew_waiting(epoch);
        self.place_due(epoch);
        self.tick_endowments_at_epoch(epoch);
        self.pay_stream(epoch);
        self.open_audits(epoch);
        self.sample_audits(epoch, &again);
        self.advance_retirements(epoch, opening_root);
        self.drain_cascade(epoch);
        self.expire_party_records(epoch);
        self.step_volumes(epoch);
        self.expire_tickets(epoch);
        self.step_reencodings(epoch);
        self.step_tickets(epoch);
        self.prune_snapshots();
        self.price_epoch();
    }

    /// Keep the checkpoint roots open retirements check lineages against,
    /// and draw each retirement's successor once its seed epoch has come,
    /// again if the one drawn is gone before its rebase.
    fn advance_retirements(&mut self, epoch: u64, opening_root: Option<[u8; 32]>) {
        if self.retirements.is_empty() {
            self.epoch_roots.clear();
            return;
        }
        if let Some(root) = opening_root {
            self.epoch_roots.insert(epoch, root);
        }
        let oldest = self
            .retirements
            .values()
            .map(|r| r.began_at)
            .min()
            .unwrap_or(epoch);
        self.epoch_roots.retain(|e, _| *e >= oldest);
        let lag = self.params.placement.seed_lag_epochs;
        let keys: Vec<ObjectKey> = self.retirements.keys().copied().collect();
        for key in keys {
            let Some(ret) = self.retirements.get(&key) else {
                continue;
            };
            if epoch < ret.began_at.saturating_add(lag) {
                continue;
            }
            if ret.mode == RetireMode::Handover {
                self.draw_handover(&key, epoch);
                continue;
            }
            let standing = ret.successor.is_some_and(|(s, _)| {
                self.objects.contains_key(&s) || ret.rebases.iter().any(|rb| rb.old == s)
            });
            if standing {
                continue;
            }
            let moved: BTreeSet<ObjectKey> = ret.rebases.iter().map(|rb| rb.old).collect();
            let candidates: Vec<(ObjectKey, u64)> = self
                .base_deps
                .get(&key)
                .into_iter()
                .flatten()
                .filter(|d| !moved.contains(*d))
                .filter_map(|d| {
                    self.objects
                        .get(d)
                        .map(|o| (*d, o.expires_at.saturating_sub(epoch)))
                })
                .collect();
            let pick = select_successor(&self.selection_seed, &key, &candidates);
            if let Some(r) = self.retirements.get_mut(&key) {
                r.successor = pick.map(|s| (s, epoch));
            }
        }
    }

    /// The handover draw of `key` at its seed epoch. The candidates are the
    /// accounts standing on it, each weighted by the longest remaining
    /// lifetime of its objects built on `key` (zero for one standing only
    /// by an NFT; the draw adds one to every weight). The drawn account
    /// owns the object from now on; the former owner's NFTs on it are
    /// unbound and the burning one is burned. With no one left standing the
    /// object is deleted as any other.
    fn draw_handover(&mut self, key: &ObjectKey, epoch: u64) {
        let Some(ret) = self.retirements.get(key).cloned() else {
            return;
        };
        let Some(obj) = self.objects.get(key) else {
            self.retirements.remove(key);
            self.retiring.remove(key);
            return;
        };
        // Taken-down content is never handed on: it stays for its
        // dependents and goes with the last of them.
        if obj.record.content_id.kind == ContentIdKind::Public
            && self.takedowns.contains(&obj.record.content_id.digest)
        {
            self.retirements.remove(key);
            if let Some(burning) = ret.burning {
                self.nft_burns.0.push(burning);
            }
            self.complete_retirements(epoch);
            return;
        }
        let former = obj.owner;
        let mut weights: BTreeMap<Address, u64> = self
            .standing(key)
            .into_iter()
            .map(|account| (account, 0))
            .collect();
        for dep in self.base_deps.get(key).into_iter().flatten() {
            if let Some(d) = self.objects.get(dep) {
                if let Some(w) = weights.get_mut(&d.owner) {
                    *w = (*w).max(d.expires_at.saturating_sub(epoch));
                }
            }
        }
        let candidates: Vec<(Address, u64)> = weights.into_iter().collect();
        self.retirements.remove(key);
        self.retiring.remove(key);
        // Everybody else left before the draw and the owner's own objects
        // still stand on it: the removal is off, as one asked for now would
        // be refused.
        if candidates.is_empty() && self.has_dependents(key) {
            return;
        }
        if let Some(burning) = ret.burning {
            self.nft_burns.0.push(burning);
        }
        let Some(successor) = select_successor(&self.selection_seed, key, &candidates) else {
            self.delete(key, epoch, ret.kind);
            return;
        };
        let former_nfts: Vec<NftId> = obj
            .references
            .iter()
            .filter(|nft| self.nfts.get(*nft).is_some_and(|(_, h)| *h == former))
            .copied()
            .collect();
        for nft in &former_nfts {
            self.unbind(nft, key);
        }
        if let Some(obj) = self.objects.get_mut(key) {
            obj.owner = successor;
        }
        self.handovers.insert(
            *key,
            HandedOver {
                epoch,
                from: former,
            },
        );
    }

    /// Write down the bytes the draw put on Mobile holders of `key`: the
    /// network's own redundancy, which no uploader pays for.
    fn count_mobile(&mut self, key: &ObjectKey) {
        let bytes = {
            let Some(obj) = self.objects.get(key) else {
                return;
            };
            if obj.custody.uneven.is_none_or(|u| u.mobile_extra_ppm == 0) {
                return;
            }
            let Some(view) = self.view(obj) else {
                return;
            };
            if view.directory.full_count() == view.directory.holders().len() {
                return;
            }
            let symbols = view
                .holder_symbols()
                .into_values()
                .filter(|(class, _)| *class == Class::Mobile)
                .fold(0u64, |acc, (_, n)| acc.saturating_add(n));
            symbols.saturating_mul(u64::from(obj.record.profile.symbol_size))
        };
        if let Some(obj) = self.objects.get_mut(key) {
            obj.endowment.fee_record.decentralization_physical_bytes = bytes;
            self.local.mobile_bytes = self.local.mobile_bytes.saturating_add(u128::from(bytes));
        }
    }

    /// Draw the placement of every record whose seed epoch has come. While
    /// the directory has fewer Full custodians than the fault base needs the
    /// record waits.
    fn place_due(&mut self, epoch: u64) {
        if self.check_holders().is_err() {
            return;
        }
        // Read the placement index, not the object table: the work follows
        // what is due. Entries are checked against the object, in key order.
        let mut candidates: BTreeSet<ObjectKey> = BTreeSet::new();
        while let Some(entry) = self.local.awaiting_placement.first_entry() {
            if *entry.key() > epoch {
                break;
            }
            candidates.extend(entry.remove());
        }
        let due: Vec<ObjectKey> = candidates
            .into_iter()
            .filter(|k| {
                self.objects
                    .get(k)
                    .is_some_and(|o| o.custody.placement.is_none() && o.custody.due_epoch <= epoch)
            })
            .collect();
        if due.is_empty() {
            return;
        }
        let digest = self.directory.digest();
        self.snapshots
            .entry(digest)
            .or_insert_with(|| self.directory.clone());
        let population = u32::try_from(self.directory.full_count()).unwrap_or(u32::MAX);
        for key in &due {
            if let Some(obj) = self.objects.get_mut(key) {
                obj.custody.uneven = obj.custody.uneven.map(|u| u.at_draw(population));
                obj.custody.placement = Some(Placement {
                    epoch,
                    seed: self.selection_seed,
                    directory: digest,
                });
            }
        }
        for key in &due {
            self.note_placed(key, epoch, digest);
            self.count_mobile(key);
        }
        // A holder that declined this content takes no share of it: the
        // shares the rule drew for it are handed on at once.
        for key in due {
            let declined: Vec<Address> = self
                .objects
                .get(&key)
                .and_then(|o| {
                    let digest = o.record.content_id.digest;
                    self.view(o).map(|v| {
                        v.first_holders()
                            .into_iter()
                            .filter(|h| self.declines.contains_key(&(digest, *h)))
                            .collect()
                    })
                })
                .unwrap_or_default();
            if declined.is_empty() {
                continue;
            }
            for holder in declined {
                self.set_flag(&key, holder, Some(HolderFlag::Lost { since: epoch }));
            }
            self.renew_object(&key, epoch);
        }
    }

    /// Whether every directory snapshot is the one its digest names. The root
    /// binds the digests, and shares are placed by the rows.
    pub(crate) fn snapshots_open(&self) -> bool {
        self.snapshots
            .iter()
            .all(|(digest, directory)| directory.digest() == *digest)
    }
    /// The class `holder` holds `obj` in: its directory class, or the class
    /// of a renewal it took.
    fn holder_class(view: &View<'_>, holder: &Address) -> Class {
        view.directory
            .get_custodian(holder)
            .map(|h| h.class)
            .or_else(|| {
                view.custody
                    .renewals
                    .iter()
                    .find(|r| r.share.validator == *holder)
                    .map(|r| r.share.class)
            })
            .unwrap_or(Class::Full)
    }

    test_visible! {
        /// Draw this epoch's audits: at most one per (object, holder), for every
        /// acknowledged holder that is not lost and has no audit open. The audit
        /// names a segment the holder holds, a symbol of its share there and a
        /// sub-block. Returns the number opened.
        fn open_audits(&mut self, epoch: u64) -> usize {
            let seed = self.epoch_seed;
            let audit = self.params.audit_epochs();
            let mut opened: Vec<(ObjectKey, Address, OpenAudit)> = Vec::new();
            for (key, obj) in self.rule_1_objects() {
                let Some(view) = self.view(obj) else {
                    continue;
                };
                let segments = view.segments();
                if segments == 0 {
                    continue;
                }
                let subs = sub_block_count(usize::from(obj.record.profile.symbol_size));
                for (holder, (class, _)) in view.holder_symbols() {
                    if obj
                        .custody
                        .flags
                        .get(&holder)
                        .is_some_and(|f| matches!(f, HolderFlag::Lost { .. }))
                        || obj.custody.audits.contains_key(&holder)
                        || view.health(&holder) == ShareHealth::Pending
                    {
                        continue;
                    }
                    let (ppm, window) = match class {
                        Class::Full => (audit.full_ppm, audit.full_window),
                        Class::Mobile => (audit.mobile_ppm, audit.mobile_window),
                    };
                    let Some(draw) = holder_draw(&seed, key, &holder, ppm) else {
                        continue;
                    };
                    for t in 0..AUDIT_SEGMENT_TRIES.min(segments) {
                        let segment = draw.segment_pick.wrapping_add(t) % segments;
                        let Some(share) = view
                            .live_shares(segment)
                            .into_iter()
                            .find(|s| s.share.validator == holder && s.acked)
                        else {
                            continue;
                        };
                        let Some(a) = view.share_ref(&share).and_then(|r| draw.audit(&r, subs)) else {
                            continue;
                        };
                        opened.push((
                            *key,
                            holder,
                            OpenAudit {
                                audit: a,
                                deadline: epoch.saturating_add(window),
                            },
                        ));
                        break;
                    }
                }
            }
            let n = opened.len();
            for (key, holder, a) in opened {
                if let Some(obj) = self.objects.get_mut(&key) {
                    obj.custody.audits.insert(holder, a);
                }
            }
            n
        }
    }

    /// Every open `(object, audit, deadline_epoch)` of `holder`.
    #[must_use]
    pub fn open_audits_for(
        &self,
        holder: &Address,
    ) -> Vec<(ObjectKey, super::custody::Audit, u64)> {
        let mut out: Vec<_> = self
            .rule_1_objects()
            .filter_map(|(key, obj)| {
                obj.custody
                    .audits
                    .get(holder)
                    .map(|a| (*key, a.audit, a.deadline))
            })
            .collect();
        out.extend(self.sampled_audits_for(holder));
        out
    }

    /// `CustodyProofBatch`: check each proof of `holder` against its open
    /// audit. A valid proof closes the audit and clears a `Suspect` flag; the
    /// batch refuses as a whole if any proof is invalid, so a refused batch
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadProof`] or [`RegistryError::UnknownObject`].
    pub fn submit_proofs(
        &mut self,
        holder: &Address,
        proofs: &[(ObjectKey, CustodyProof)],
        epoch: u64,
    ) -> Result<usize, RegistryError> {
        let mut hits: BTreeSet<ObjectKey> = BTreeSet::new();
        for (key, proof) in proofs {
            let obj = self.objects.get(key).ok_or(RegistryError::UnknownObject)?;
            let open = obj
                .custody
                .audits
                .get(holder)
                .filter(|a| epoch <= a.deadline)
                .ok_or(RegistryError::BadProof)?;
            let view = self.view(obj).ok_or(RegistryError::BadProof)?;
            // The audited symbol must sit in the holder's own share.
            let owns = view.live_shares(proof.segment).iter().any(|s| {
                s.share.validator == *holder
                    && proof.esi >= s.share.first_esi
                    && u64::from(proof.esi)
                        < u64::from(s.share.first_esi) + u64::from(s.share.symbols)
            });
            if !hits.insert(*key) || !owns || !view.verify(&open.audit, proof) {
                return Err(RegistryError::BadProof);
            }
        }
        for key in &hits {
            if let Some(obj) = self.objects.get_mut(key) {
                obj.custody.audits.remove(holder);
                if obj.custody.is_suspect(holder) {
                    obj.custody.flags.remove(holder);
                }
                if let Some(HolderFlag::Releasing { unseen, .. }) =
                    obj.custody.flags.get_mut(holder)
                {
                    *unseen = None;
                }
            }
        }
        Ok(hits.len())
    }

    /// `ReclaimShare`: a lost holder shows it still keeps its shares of
    /// `key` by answering the reclaim challenges of this epoch's seed (one
    /// symbol and sub-block each, spread over its shares). It becomes healthy
    /// again; renewals that replace it and are not acknowledged yet are
    /// dropped. Segments whose renewal was already acknowledged stay with the
    /// new holder.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadRepair`] when the holder is not lost or holds
    /// nothing left, [`RegistryError::BadProof`] when an answer is missing or
    /// wrong.
    pub fn reclaim(
        &mut self,
        holder: &Address,
        key: &ObjectKey,
        proofs: &[CustodyProof],
    ) -> Result<usize, RegistryError> {
        let obj = self.objects.get(key).ok_or(RegistryError::UnknownObject)?;
        if !obj.custody.is_lost(holder) || self.is_lost_everywhere(holder) {
            return Err(RegistryError::BadRepair("only a lost holder reclaims"));
        }
        let view = self.view(obj).ok_or(RegistryError::BadProof)?;
        let shares = view.holder_shares(holder);
        if shares.is_empty() {
            return Err(RegistryError::BadRepair("every share was already renewed"));
        }
        let refs: Vec<_> = shares.iter().filter_map(|s| view.share_ref(s)).collect();
        let subs = sub_block_count(usize::from(obj.record.profile.symbol_size));
        let challenges = reclaim_challenges(&self.epoch_seed, key, holder, &refs, subs);
        if challenges.is_empty() || challenges.len() != proofs.len() {
            return Err(RegistryError::BadProof);
        }
        for (challenge, proof) in challenges.iter().zip(proofs) {
            if !view.verify(challenge, proof) {
                return Err(RegistryError::BadProof);
            }
        }
        let restored = shares.len();
        if let Some(obj) = self.objects.get_mut(key) {
            obj.custody.audits.remove(holder);
        }
        self.take_back(key, holder);
        self.confirm(key);
        Ok(restored)
    }

    /// The reclaim challenges `holder` must answer for `key` this epoch.
    #[must_use]
    pub fn reclaim_challenges(
        &self,
        key: &ObjectKey,
        holder: &Address,
    ) -> Vec<super::custody::Audit> {
        let Some(obj) = self.objects.get(key) else {
            return Vec::new();
        };
        let Some(view) = self.view(obj) else {
            return Vec::new();
        };
        let refs: Vec<_> = view
            .holder_shares(holder)
            .iter()
            .filter_map(|s| view.share_ref(s))
            .collect();
        let subs = sub_block_count(usize::from(obj.record.profile.symbol_size));
        reclaim_challenges(&self.epoch_seed, key, holder, &refs, subs)
    }

    /// Close every audit window that ended before `epoch`: each is a miss
    /// and makes its holder `Suspect`. Only staying unseen for the loss time
    /// makes a holder lost ([`Self::begin_epoch`]). Returns the number of
    /// misses.
    fn close_windows(&mut self, epoch: u64) -> usize {
        // A holder that misses is unseen since its audit opened: it had
        // nothing to answer before that, and the loss time counts from
        // there, not from the end of the answer window.
        let audit = self.params.audit_epochs();
        let mut ended: Vec<(ObjectKey, Address, u64)> = Vec::new();
        for (key, obj) in self.rule_1_objects() {
            let view = self.view(obj);
            for (h, a) in &obj.custody.audits {
                if a.deadline >= epoch {
                    continue;
                }
                let window = match view.as_ref().map(|v| Self::holder_class(v, h)) {
                    Some(Class::Mobile) => audit.mobile_window,
                    _ => audit.full_window,
                };
                ended.push((*key, *h, a.deadline.saturating_sub(window)));
            }
        }
        let missed = ended.len();
        for (key, h, opened) in ended {
            let Some(obj) = self.objects.get_mut(&key) else {
                continue;
            };
            obj.custody.audits.remove(&h);
            let next = match obj.custody.flags.get(&h) {
                Some(HolderFlag::Lost { .. } | HolderFlag::Gone { .. }) => continue,
                Some(HolderFlag::Releasing { since, unseen }) => HolderFlag::Releasing {
                    since: *since,
                    unseen: Some(unseen.unwrap_or(opened)),
                },
                Some(HolderFlag::Suspect { since, misses }) => HolderFlag::Suspect {
                    since: *since,
                    misses: misses.saturating_add(1),
                },
                None => HolderFlag::Suspect {
                    since: opened,
                    misses: 1,
                },
            };
            obj.custody.flags.insert(h, next);
        }
        missed
    }

    /// Turn into losses every `Suspect` holder unseen past its class loss
    /// time, and every first-placement holder that never acknowledged by the
    /// deadline.
    fn mark_losses(&mut self, epoch: u64) {
        let audit = self.params.audit_epochs();
        let ack_deadline = self.params.ack_deadline_epochs();
        let mut lost: Vec<(ObjectKey, Address)> = Vec::new();
        for (key, obj) in self.rule_1_objects() {
            let Some(view) = self.view(obj) else {
                continue;
            };
            for (h, flag) in &obj.custody.flags {
                if let HolderFlag::Suspect { since, .. }
                | HolderFlag::Releasing {
                    unseen: Some(since),
                    ..
                } = flag
                {
                    let limit = match Self::holder_class(&view, h) {
                        Class::Full => audit.full_loss,
                        Class::Mobile => audit.mobile_loss,
                    };
                    if epoch.saturating_sub(*since) >= limit {
                        lost.push((*key, *h));
                    }
                }
            }
            let placed_at = obj.custody.placement.map_or(epoch, |p| p.epoch);
            if !obj.custody_confirmed && epoch.saturating_sub(placed_at) >= ack_deadline {
                for h in view.first_holders() {
                    let acked = view
                        .directory
                        .index_of(&h)
                        .is_some_and(|i| obj.custody.acked(i));
                    if !acked && obj.custody.flag(&h).is_none() {
                        lost.push((*key, h));
                    }
                }
            }
        }
        for (key, h) in lost {
            if let Some(obj) = self.objects.get_mut(&key) {
                obj.custody
                    .flags
                    .insert(h, HolderFlag::Lost { since: epoch });
                obj.custody.audits.remove(&h);
            }
        }
    }

    /// Hand every assignment not acknowledged within the ack deadline to
    /// the next holder: first-placement holders that never acknowledged
    /// become lost and are renewed, and renewals past the deadline move on.
    /// Returns how many assignments moved.
    pub fn handover_unacked(&mut self, epoch: u64) -> usize {
        let deadline = self.params.ack_deadline_epochs();
        let stale: usize = self
            .objects
            .values()
            .map(|o| {
                o.custody
                    .renewals
                    .iter()
                    .filter(|r| !r.acked && epoch.saturating_sub(r.assigned_epoch) >= deadline)
                    .count()
            })
            .sum();
        let lost = |r: &Self| -> usize {
            r.objects
                .values()
                .map(|o| {
                    o.custody
                        .flags
                        .values()
                        .filter(|f| matches!(f, HolderFlag::Lost { .. }))
                        .count()
                })
                .sum()
        };
        let before = lost(self);
        self.mark_losses(epoch);
        let newly_lost = lost(self).saturating_sub(before);
        self.renew_all(epoch);
        stale + newly_lost
    }

    /// Renew the shares of every lost holder, and hand every renewal its
    /// new holder did not acknowledge in time to the next holder.
    fn renew_all(&mut self, epoch: u64) {
        let keys: Vec<ObjectKey> = self
            .rule_1_objects()
            .filter(|(_, o)| {
                o.custody
                    .flags
                    .values()
                    .any(|f| !matches!(f, HolderFlag::Gone { .. }))
                    || o.custody.renewals.iter().any(|r| !r.acked)
            })
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            self.renew_object(&key, epoch);
        }
    }

    /// Renew every live share of every lost holder of `key` that has no
    /// renewal waiting, and reassign renewals past their deadline.
    fn renew_object(&mut self, key: &ObjectKey, epoch: u64) {
        let ack_deadline = self.params.ack_deadline_epochs();
        let (todo, stale): (Vec<LiveShare>, Vec<usize>) = {
            let Some(obj) = self.objects.get(key) else {
                return;
            };
            let Some(view) = self.view(obj) else {
                return;
            };
            let mut todo = Vec::new();
            // The renewals waiting, by `(segment, replaced holder)`: one pass
            // over the renewals, so the work is linear in segments plus
            // renewals rather than their product.
            let waiting: BTreeSet<(u64, Address)> = obj
                .custody
                .renewals
                .iter()
                .filter(|r| !r.acked)
                .map(|r| (r.segment, r.replaces))
                .collect();
            let lost: BTreeSet<Address> = obj
                .custody
                .flags
                .iter()
                .filter(|(_, flag)| {
                    matches!(flag, HolderFlag::Lost { .. } | HolderFlag::Releasing { .. })
                })
                .map(|(h, _)| *h)
                .collect();
            // Reading the shares of a segment ranks the whole directory, so
            // each segment is read once for all lost holders, and one whose
            // renewals all wait is not read at all. A renewal waits for up to
            // its deadline, and every node takes this step each epoch.
            for segment in 0..view.segments() {
                let absent = |h: &Address| lost.contains(h) && !waiting.contains(&(segment, *h));
                if !lost.iter().any(absent) {
                    continue;
                }
                let shares = view.live_shares(segment).into_iter();
                todo.extend(shares.filter(|s| absent(&s.share.validator)));
            }
            // Holder by holder: the order the renewals are drawn in.
            todo.sort_by_key(|share| (share.share.validator, share.segment));
            let stale = obj
                .custody
                .renewals
                .iter()
                .enumerate()
                .filter(|(_, r)| !r.acked && epoch.saturating_sub(r.assigned_epoch) >= ack_deadline)
                .map(|(i, _)| i)
                .collect();
            (todo, stale)
        };
        for share in &todo {
            self.renew_share(key, share, epoch);
        }
        for i in stale {
            self.reassign_renewal(key, i, epoch);
        }
        self.replace_vanished_repairers(key);
    }

    /// The holders a renewal of `segment` must avoid: the segment's live
    /// holders, holders of renewals waiting, holders this object flags as
    /// missing audits or lost (a lost holder's share replaced in this
    /// segment no longer makes it a live holder here, and it is the last
    /// validator fresh symbols of this object should go to), and validators
    /// that declined the content. With `gone_too`, also the holders lost
    /// here and replaced everywhere.
    fn renewal_exclusions(
        &self,
        obj: &ObjectEntry,
        live: &[LiveShare],
        segment: u64,
        gone_too: bool,
    ) -> Vec<Address> {
        let mut exclude: Vec<Address> = live.iter().map(|s| s.share.validator).collect();
        exclude.extend(
            obj.custody
                .flags
                .iter()
                .filter(|(_, f)| gone_too || !matches!(f, HolderFlag::Gone { .. }))
                .map(|(h, _)| *h),
        );
        exclude.extend(
            obj.custody
                .renewals
                .iter()
                .filter(|r| r.segment == segment && !r.acked)
                .map(|r| r.share.validator),
        );
        let digest = obj.record.content_id.digest;
        exclude.extend(
            self.declines
                .range((digest, [0u8; 32])..=(digest, [0xFF; 32]))
                .map(|((_, v), _)| *v),
        );
        exclude.extend(self.book.lost.keys());
        exclude
    }

    /// Where the next `size` fresh symbols of `segment` start: after the
    /// first placement or the last renewal, inside the committed space or a
    /// space opened later.
    fn fresh_range(view: &View<'_>, segment: u64, size: u32) -> Option<u32> {
        let cursor = match view.custody.cursors.get(&segment) {
            Some(c) => *c,
            None => view.first_placement(segment).ok()?.end_esi(),
        };
        let mut spaces: Vec<(u32, u32)> = vec![(0, view.record.space_of(segment))];
        spaces.extend(
            view.custody
                .spaces
                .iter()
                .filter(|s| s.segment == segment)
                .map(|s| (s.first_esi, s.count)),
        );
        spaces.sort_unstable();
        spaces.into_iter().find_map(|(first, count)| {
            let end = u64::from(first) + u64::from(count);
            let start = cursor.max(first);
            (u64::from(start) + u64::from(size) <= end).then_some(start)
        })
    }

    /// The holder a renewal of `segment` replacing `replaces` goes to: a
    /// validator in good standing first and, when none is left, one lost
    /// here before and replaced everywhere (it may be back; a renewal it
    /// does not acknowledge moves on at the deadline).
    fn draw_renewal_holder(
        &self,
        obj: &ObjectEntry,
        view: &View<'_>,
        live: &[LiveShare],
        segment: u64,
        class: Class,
        replaces: &Address,
    ) -> Option<super::placement::Holder> {
        let draw = |gone_too: bool, accept: &dyn Fn(&Holder) -> bool| {
            let mut exclude = self.renewal_exclusions(obj, live, segment, gone_too);
            exclude.push(*replaces);
            renewal_holder(
                &self.selection_seed,
                &obj.record.commitment,
                segment,
                &self.directory,
                class,
                &exclude,
                accept,
            )
        };
        let anyone = |_: &Holder| true;
        let Some(uneven) = obj.custody.uneven else {
            return draw(true, &anyone).or_else(|| draw(false, &anyone));
        };
        // The holders of the segment by consensus domain, the one replaced
        // left out: no domain takes more of them than the segment can lose,
        // while some other domain can.
        let mut domains: BTreeMap<u32, u32> = BTreeMap::new();
        let standing = live
            .iter()
            .map(|s| s.share)
            .chain(
                obj.custody
                    .renewals
                    .iter()
                    .filter(|r| r.segment == segment && !r.acked)
                    .map(|r| r.share),
            )
            .filter(|s| s.class == Class::Full && s.validator != *replaces);
        for share in standing {
            let holder = self
                .directory
                .get_custodian(&share.validator)
                .or_else(|| view.directory.get_custodian(&share.validator));
            if let Some(h) = holder {
                let n = domains.entry(h.domain).or_default();
                *n = n.saturating_add(1);
            }
        }
        let cap = uneven.faults.max(1);
        let spread = |h: &Holder| domains.get(&h.domain).copied().unwrap_or(0) < cap;
        draw(true, &spread)
            .or_else(|| draw(true, &anyone))
            .or_else(|| draw(false, &spread))
            .or_else(|| draw(false, &anyone))
    }

    /// Renew one live share of `key` on a new holder. Under rule 2 the new
    /// holder takes the very symbols the old one had, so a segment never
    /// runs out; under rule 1 it takes fresh ones, and a segment whose space
    /// ran out is marked for a new space. A share whose renewal still waits
    /// is left alone: repeating a release must not grow the object's state.
    fn renew_share(&mut self, key: &ObjectKey, lost: &LiveShare, epoch: u64) {
        let renewal = {
            let Some(obj) = self.objects.get(key) else {
                return;
            };
            let Some(view) = self.view(obj) else {
                return;
            };
            let segment = lost.segment;
            let same_symbols = obj.custody.uneven.is_some();
            let waits = |r: &Renewal| {
                !r.acked
                    && r.segment == segment
                    && if same_symbols {
                        r.share.first_esi == lost.share.first_esi
                    } else {
                        r.replaces == lost.share.validator
                    }
            };
            if obj.custody.renewals.iter().any(waits) {
                return;
            }
            let start = if same_symbols {
                Some(lost.share.first_esi)
            } else {
                Self::fresh_range(&view, segment, lost.share.symbols)
            };
            let Some(start) = start else {
                if let Some(obj) = self.objects.get_mut(key) {
                    obj.custody.exhausted.insert(segment);
                }
                return;
            };
            let live = view.live_shares(segment);
            let Some(next) = self.draw_renewal_holder(
                obj,
                &view,
                &live,
                segment,
                lost.share.class,
                &lost.share.validator,
            ) else {
                return;
            };
            // A holder that leaves in good order still has the symbols: it
            // hands them over itself, and nobody decodes the segment.
            let hands_over =
                same_symbols && lost.acked && obj.custody.serves(&lost.share.validator);
            let repairer = if hands_over {
                lost.share.validator
            } else {
                Self::standing_repairer(&live, &view, key, segment, &lost.share.validator)
                    .unwrap_or(next.address)
            };
            Renewal {
                segment,
                replaces: lost.share.validator,
                share: Share {
                    validator: next.address,
                    class: next.class,
                    first_esi: start,
                    symbols: lost.share.symbols,
                },
                repairer,
                assigned_epoch: epoch,
                acked: false,
                same_symbols,
            }
        };
        if let Some(obj) = self.objects.get_mut(key) {
            if !renewal.same_symbols {
                obj.custody.cursors.insert(
                    renewal.segment,
                    renewal
                        .share
                        .first_esi
                        .saturating_add(renewal.share.symbols),
                );
            }
            obj.custody.renewals.push(renewal);
        }
        self.note_unsettled(key);
    }

    /// The sound Full holder that rebuilds `segment` of `key` for whoever
    /// takes the share of `replaced`.
    fn standing_repairer(
        live: &[LiveShare],
        view: &View<'_>,
        key: &ObjectKey,
        segment: u64,
        replaced: &Address,
    ) -> Option<Address> {
        let sound: Vec<Address> = live
            .iter()
            .filter(|s| {
                s.acked
                    && s.share.class == Class::Full
                    && s.share.validator != *replaced
                    && view.custody.flag(&s.share.validator).is_none()
                    && !view.lost(&s.share.validator)
            })
            .map(|s| s.share.validator)
            .collect();
        super::repair::assign_repairer(key, segment, &sound, 0)
    }

    /// A holder that was handing its share over and went missing midway
    /// hands nothing over: a sound holder rebuilds the share instead.
    fn replace_vanished_repairers(&mut self, key: &ObjectKey) {
        let next: Vec<(usize, Address)> = {
            let Some(obj) = self.objects.get(key) else {
                return;
            };
            let gone = |r: &Renewal| {
                !r.acked && r.repairer == r.replaces && !obj.custody.serves(&r.replaces)
            };
            if !obj.custody.renewals.iter().any(gone) {
                return;
            }
            let Some(view) = self.view(obj) else {
                return;
            };
            obj.custody
                .renewals
                .iter()
                .enumerate()
                .filter(|(_, r)| gone(r))
                .map(|(i, r)| {
                    let who = Self::standing_repairer(
                        &view.live_shares(r.segment),
                        &view,
                        key,
                        r.segment,
                        &r.replaces,
                    );
                    (i, who.unwrap_or(r.share.validator))
                })
                .collect()
        };
        if let Some(obj) = self.objects.get_mut(key) {
            for (i, who) in next {
                if let Some(r) = obj.custody.renewals.get_mut(i) {
                    r.repairer = who;
                }
            }
        }
    }

    /// Hand renewal `index` of `key`, unacknowledged past its deadline, to
    /// the next holder. The fresh range stays: no one acknowledged it.
    fn reassign_renewal(&mut self, key: &ObjectKey, index: usize, epoch: u64) {
        let next = {
            let Some(obj) = self.objects.get(key) else {
                return;
            };
            let Some(view) = self.view(obj) else {
                return;
            };
            let Some(r) = obj.custody.renewals.get(index).copied() else {
                return;
            };
            let live = view.live_shares(r.segment);
            self.draw_renewal_holder(obj, &view, &live, r.segment, r.share.class, &r.replaces)
        };
        if let (Some(next), Some(obj)) = (next, self.objects.get_mut(key)) {
            if let Some(r) = obj.custody.renewals.get_mut(index) {
                r.share.validator = next.address;
                r.share.class = next.class;
                r.assigned_epoch = epoch;
            }
        }
    }

    /// Open a new symbol space for `segment` of `key` after the committed one
    /// ran out: the root over `count` fresh symbols starting after every
    /// space so far. Runs only from a passed governance decision (two lanes,
    /// LDF final). Returns the first ESI of the space.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], or [`RegistryError::BadRepair`] for
    /// a segment that does not exist, a zero root or a space past the ESI
    /// range.
    pub fn recommit_segment(
        &mut self,
        key: &ObjectKey,
        segment: u64,
        root: [u8; 32],
    ) -> Result<u32, RegistryError> {
        let obj = self
            .objects
            .get_mut(key)
            .ok_or(RegistryError::UnknownObject)?;
        let segments =
            Segmentation::new(obj.record.object_len, &obj.record.profile).map_or(0, |s| s.count());
        if segment >= segments || root == [0u8; 32] {
            return Err(RegistryError::BadRepair("no such segment, or a zero root"));
        }
        if obj.custody.uneven.is_some() {
            return Err(RegistryError::BadRepair(
                "rule 2 renews the same symbols and never opens a space",
            ));
        }
        let count = obj.record.space_of(segment);
        let first = obj
            .custody
            .spaces
            .iter()
            .filter(|s| s.segment == segment)
            .map(|s| u64::from(s.first_esi) + u64::from(s.count))
            .max()
            .unwrap_or(u64::from(count));
        if first + u64::from(count) > MAX_ESI {
            return Err(RegistryError::BadRepair("the space is past the ESI range"));
        }
        let first_esi = u32::try_from(first).map_err(|_| RegistryError::BadRepair("ESI"))?;
        obj.custody.spaces.push(SegmentSpace {
            segment,
            root,
            first_esi,
            count,
        });
        obj.custody.exhausted.remove(&segment);
        Ok(first_esi)
    }

    fn tick_endowments_at_epoch(&mut self, epoch: u64) {
        let mut payouts: Vec<(ObjectKey, Vec<ShareRewardInput>)> = Vec::new();
        for (key, obj) in self.rule_1_objects() {
            if obj.endowment.remaining_balance == 0 {
                continue;
            }
            let Some(view) = self.view(obj) else {
                continue;
            };
            let symbol_size = u64::from(obj.record.profile.symbol_size);
            let digest = obj.record.content_id.digest;
            let inputs = view
                .holder_symbols()
                .into_iter()
                .map(|(holder, (_, symbols))| {
                    let declined = self.declines.contains_key(&(digest, holder));
                    let eligible = matches!(
                        view.health(&holder),
                        ShareHealth::Healthy | ShareHealth::Releasing
                    ) && !declined;
                    ShareRewardInput {
                        validator: holder,
                        symbol_bytes: symbols.saturating_mul(symbol_size),
                        eligible,
                        presence_ppm: self
                            .presence_ppm
                            .get(&holder)
                            .copied()
                            .unwrap_or(PRESENCE_PPM_SCALE),
                    }
                })
                .collect();
            payouts.push((*key, inputs));
        }
        for (key, inputs) in payouts {
            let Some(obj) = self.objects.get_mut(&key) else {
                continue;
            };
            let remaining_epochs = obj.expires_at.saturating_sub(epoch).saturating_add(1);
            let settlement =
                distribute_object_endowment_epoch(&mut obj.endowment, remaining_epochs, &inputs, 0);
            for (validator, amount) in settlement.holder_payouts {
                self.vest(validator, amount);
            }
            self.pay_pool(settlement.forfeited_to_security_pool);
        }
    }

    test_visible! {
        /// The custody rewards `validator` earned and was not paid yet.
        #[must_use]
        fn validator_custody_credit(&self, validator: &Address) -> u64 {
            self.custody_credits.get(validator).copied().unwrap_or(0)
        }
    }

    /// What missed audits, declined shares and early burns forfeited and the
    /// next epoch boundary moves to the Network Security Pool.
    #[must_use]
    #[cfg(test)]
    pub const fn forfeited_security_pool_total(&self) -> u64 {
        self.forfeited_pool_total
    }

    /// The presence layer saw `holder` absent at `epoch`: every object it
    /// holds marks it `Suspect` from then on (an existing flag keeps its
    /// start). Loss still waits for the class loss time. Returns how many
    /// objects changed.
    #[cfg(test)]
    pub fn mark_unseen(&mut self, holder: &Address, epoch: u64) -> usize {
        let keys: Vec<ObjectKey> = self
            .objects
            .iter()
            .filter(|(_, obj)| {
                obj.custody.flag(holder).is_none()
                    && self.view(obj).is_some_and(|v| {
                        v.first_holds(holder)
                            || obj
                                .custody
                                .renewals
                                .iter()
                                .any(|r| r.share.validator == *holder)
                    })
            })
            .map(|(k, _)| *k)
            .collect();
        for key in &keys {
            if let Some(obj) = self.objects.get_mut(key) {
                obj.custody.flags.insert(
                    *holder,
                    HolderFlag::Suspect {
                        since: epoch,
                        misses: 0,
                    },
                );
            }
        }
        keys.len()
    }

    /// Ages of currently open audits. An audit of the first placement rule
    /// carries no opening epoch: it is the deadline minus the class window.
    #[must_use]
    pub fn open_audit_ages(&self, epoch: u64) -> Vec<u64> {
        let audit = self.params.audit_epochs();
        let mut ages = Vec::new();
        for obj in self.objects.values() {
            let Some(view) = self.view(obj) else {
                continue;
            };
            for (holder, a) in &obj.custody.audits {
                let window = match Self::holder_class(&view, holder) {
                    Class::Full => audit.full_window,
                    Class::Mobile => audit.mobile_window,
                };
                ages.push(epoch.saturating_sub(a.deadline.saturating_sub(window)));
            }
        }
        // Under the second placement rule the book holds them.
        ages.extend(
            self.book
                .audits
                .values()
                .map(|a| epoch.saturating_sub(a.opened)),
        );
        ages
    }

    /// Segments of `key` with a loss not yet made good: a renewal waiting, a
    /// space run out, or a lost holder's share not renewed yet.
    #[must_use]
    pub fn segments_at_risk(&self, key: &ObjectKey) -> usize {
        self.objects.get(key).map_or(0, |o| {
            usize::try_from(self.custody_totals(o)[2]).unwrap_or(usize::MAX)
        })
    }

    /// The Full and Mobile custody bytes of a row and its segments at risk.
    /// All three follow from the row alone (its placement names its directory
    /// snapshot and its bounds), so they are kept with it until it changes:
    /// the metrics ask for every row on every block, and one lost holder
    /// marks every object it holds.
    fn custody_totals(&self, row: &Shared<ObjectEntry>) -> [u64; 3] {
        row.totals_of(|obj| {
            let [mut full, mut mobile] = [0u64; 2];
            if let Some(view) = self.view(obj) {
                let symbol_size = u64::from(obj.record.profile.symbol_size);
                for (class, symbols) in view.holder_symbols().into_values() {
                    let bytes = symbols.saturating_mul(symbol_size);
                    match class {
                        Class::Full => full = full.saturating_add(bytes),
                        Class::Mobile => mobile = mobile.saturating_add(bytes),
                    }
                }
            }
            [full, mobile, self.count_at_risk(obj) as u64]
        })
    }

    fn count_at_risk(&self, obj: &ObjectEntry) -> usize {
        let mut at_risk: BTreeSet<u64> = obj
            .custody
            .renewals
            .iter()
            .filter(|r| !r.acked)
            .map(|r| r.segment)
            .collect();
        at_risk.extend(obj.custody.exhausted.iter().copied());
        if let Some(view) = self.view(obj) {
            let lost: BTreeSet<Address> = obj
                .custody
                .flags
                .iter()
                .filter(|(_, flag)| {
                    matches!(flag, HolderFlag::Lost { .. } | HolderFlag::Releasing { .. })
                })
                .map(|(h, _)| *h)
                .collect();
            at_risk.extend(view.segments_held_by(&lost));
        }
        at_risk.len()
    }

    /// Sum of [`Self::segments_at_risk`] over every live object.
    #[must_use]
    pub fn total_segments_at_risk(&self) -> usize {
        self.objects
            .keys()
            .map(|key| self.segments_at_risk(key))
            .sum()
    }

    /// Open repair duties across every live object.
    #[must_use]
    pub fn repair_backlog(&self) -> usize {
        self.objects
            .values()
            .map(|o| o.custody.renewals.iter().filter(|r| !r.acked).count())
            .sum()
    }

    /// Physical custody required by the live placements, as `(full,
    /// mobile)` bytes. Lost shares stay counted until their renewal is
    /// acknowledged; this is not an observation of remote disks.
    #[must_use]
    pub fn custody_bytes_by_class(&self) -> (u64, u64) {
        let mut full = 0u64;
        let mut mobile = 0u64;
        for object in self.objects.values() {
            let [f, m, _] = self.custody_totals(object);
            full = full.saturating_add(f);
            mobile = mobile.saturating_add(m);
        }
        (full, mobile)
    }

    /// Number of live objects in the rooted registry.
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// The custody view of `key`: its shares, recomputed from the placement
    /// rule. `None` for an unknown object or one not placed yet.
    #[must_use]
    pub fn object_view(&self, key: &ObjectKey) -> Option<View<'_>> {
        self.objects.get(key).and_then(|o| self.view(o))
    }

    /// The roots a reader checks symbols of `key` against.
    #[must_use]
    pub fn object_roots(&self, key: &ObjectKey) -> Option<ObjectRoots> {
        self.objects.get(key).map(|o| o.custody.roots_of(&o.record))
    }

    /// The live shares of `segment` of `key`.
    #[must_use]
    pub fn segment_shares(&self, key: &ObjectKey, segment: u64) -> Vec<LiveShare> {
        self.object_view(key)
            .map(|v| v.live_shares(segment))
            .unwrap_or_default()
    }

    /// One page of the shares `validator` holds or is assigned, in object
    /// key order after `cursor`, at most `limit` (capped at
    /// [`MAX_CUSTODY_PAGE`]) objects. With `pending_only`, only objects that
    /// wait on this validator: an unacknowledged share, a renewal assigned
    /// to it, or an open audit. `next_cursor` names where the next page
    /// starts, or is null at the end. The work of a page is bounded as its
    /// size is, so a page can carry fewer objects than asked, or none, and
    /// still name a next one.
    #[must_use]
    pub fn custody_page(
        &self,
        validator: &Address,
        cursor: Option<ObjectKey>,
        limit: usize,
        pending_only: bool,
    ) -> serde_json::Value {
        let limit = limit.clamp(1, MAX_CUSTODY_PAGE);
        let first = cursor.unwrap_or_default();
        let mut objects: Vec<serde_json::Value> = Vec::new();
        let mut next_cursor: Option<ObjectKey> = None;
        let mut scanned: Option<ObjectKey> = None;
        let mut rows = 0usize;
        let mut segments = 0u64;
        for (k, o) in self.objects.iter_from(&first) {
            if cursor == Some(*k) {
                continue;
            }
            let view = self.view(o).filter(|v| v.may_hold(validator));
            let cost = view.as_ref().map_or(0, View::segments);
            if scanned.is_some()
                && (objects.len() == limit
                    || rows == MAX_CUSTODY_SCAN
                    || segments.saturating_add(cost) > MAX_CUSTODY_SEGMENTS)
            {
                next_cursor = scanned;
                break;
            }
            scanned = Some(*k);
            rows += 1;
            segments = segments.saturating_add(cost);
            let Some(view) = view else {
                continue;
            };
            let shares = view.holder_shares(validator);
            let assigned: Vec<&Renewal> = o
                .custody
                .renewals
                .iter()
                .filter(|r| !r.acked && r.share.validator == *validator)
                .collect();
            if shares.is_empty() && assigned.is_empty() {
                continue;
            }
            let audit = o.custody.audits.get(validator);
            if pending_only
                && assigned.is_empty()
                && audit.is_none()
                && shares.iter().all(|s| s.acked)
            {
                continue;
            }
            objects.push(serde_json::json!({
                "commitment": hex::encode(k),
                "health": health_name(view.health(validator)),
                "shares": shares.iter().map(|s| serde_json::json!({
                    "segment": s.segment,
                    "first_esi": s.share.first_esi,
                    "symbols": s.share.symbols,
                    "acked": s.acked,
                })).collect::<Vec<_>>(),
                "waiting": assigned.into_iter().map(renewal_json).collect::<Vec<_>>(),
                "open_audit": audit.map(|a| serde_json::json!({
                    "segment": a.audit.segment,
                    "position": a.audit.position,
                    "sub_block": a.audit.sub_block,
                    "deadline_epoch": a.deadline,
                })),
            }));
        }
        serde_json::json!({
            "validator": hex::encode(validator),
            "count": objects.len(),
            "unpaid_custody_rewards": self.validator_custody_credit(validator),
            "objects": objects,
            "next_cursor": next_cursor.map(hex::encode),
        })
    }

    /// The RPC read: one object, or one validator's shares.
    #[must_use]
    pub fn query_json(&self, query: &BudQuery) -> serde_json::Value {
        match query {
            BudQuery::Object(key) => {
                if let Some(o) = self.objects.get(key) {
                    serde_json::json!({
                        "commitment": hex::encode(key),
                        "status": "live",
                        "owner": hex::encode(o.owner),
                        // The whole record, as a reader decodes and checks it.
                        "record": serde_json::to_value(&o.record).unwrap_or(serde_json::Value::Null),
                        "content_digest": hex::encode(o.record.content_id.digest),
                        "content_len": o.record.content_id.len,
                        "sealed": o.record.content_id.kind == ContentIdKind::Sealed,
                        "object_len": o.record.object_len,
                        "profile": o.record.profile.id,
                        "codec": o.record.codec,
                        "codec_name": bud_codec::registry::entry(o.record.codec).map_or("unknown", |row| row.name),
                        "symbols_per_segment": o.record.symbols_per_segment,
                        "class": o.record.class.name(),
                        // A volume: what the chain keeps of its members.
                        "members": self.volume(key).map(|v| v.set),
                        "members_live": self.volume(key).map(super::registry::VolumeEntry::live_members),
                        "placement_rule": o.record.placement_rule,
                        "segments": Segmentation::new(o.record.object_len, &o.record.profile).map_or(0, |s| s.count()),
                        "segments_root": hex::encode(o.record.segments_root),
                        "placement": o.custody.placement.map(|p| serde_json::json!({
                            "epoch": p.epoch,
                            "seed": hex::encode(p.seed),
                            "directory": hex::encode(p.directory),
                        })),
                        "spaces": o.custody.spaces.iter().map(|r| serde_json::json!({
                            "segment": r.segment,
                            "root": hex::encode(r.root),
                            "first_esi": r.first_esi,
                            "count": r.count,
                        })).collect::<Vec<_>>(),
                        "references": o.references.len(),
                        "retiring": self.retiring.contains(key),
                        // A handover waiting for its draw, or the one that
                        // gave the object its owner.
                        "handover": self.retirements.get(key)
                            .filter(|r| r.mode == RetireMode::Handover)
                            .map(|r| serde_json::json!({
                                "began_at": r.began_at,
                                "draw_at": r.began_at.saturating_add(self.params.placement.seed_lag_epochs),
                                "standing": self.standing(key).len(),
                            })),
                        "handed_over": self.handovers.get(key).map(|h| serde_json::json!({
                            "epoch": h.epoch,
                            "from": hex::encode(h.from),
                        })),
                        "outer": self.outer(key).map(|o| serde_json::json!({
                            "object": hex::encode(o.object),
                            "parity": o.parity,
                        })),
                        "outer_of": self.outer_of(key).map(hex::encode),
                        "bases": self.maps.get(key).map(|m| m.bases.iter().map(hex::encode).collect::<Vec<_>>()),
                        "parts": self.maps.get(key).map(|m| m.parts.clone()),
                        "depth": self.maps.get(key).map(|m| m.depth),
                        // What a QR video that would lean on it asks first.
                        "film": self.standing_of(key),
                        "part_of": self.part_of.get(key).map(hex::encode),
                        "dependents": self.dependents(key),
                        "custody_confirmed": o.custody_confirmed,
                        "expires_at_epoch": o.expires_at,
                        "repairs_due": self.repairs_due(key),
                        "endowment": {
                            "user_physical_bytes": o.endowment.fee_record.user_physical_bytes,
                            "decentralization_physical_bytes": o.endowment.fee_record.decentralization_physical_bytes,
                            "total_deposited": o.endowment.total_deposited,
                            "remaining_balance": self.unspent(o),
                            "gateway_paid": o.endowment.gateway_paid,
                            "forfeited_to_security_pool": o.endowment.forfeited_to_security_pool,
                        },
                        "replaced_by": self
                            .replacement(key)
                            .filter(|r| !r.finalized)
                            .map(|r| hex::encode(r.new)),
                        // A shorter object proposed for this one. Once it
                        // is accepted a reader may take it first.
                        "sealed_reencoding": self.sealed_reencoding(key).map(|r| serde_json::json!({
                            "new": hex::encode(r.new),
                            "due": r.due,
                        })),
                        "reencoding": self.reencoding(key).map(|r| serde_json::json!({
                            "new": hex::encode(r.new),
                            "stage": match r.stage {
                                ReencodeStage::Voting => "voting",
                                ReencodeStage::Probation => "probation",
                                ReencodeStage::Challenged { .. } => "challenged",
                            },
                            "due_epoch": r.due,
                            "bond": r.bond,
                            "committee": r.committee.iter().map(hex::encode).collect::<Vec<_>>(),
                            "yes": r.yes.len(),
                            "no": r.no.len(),
                        })),
                        "pending_fallback_commitment": self
                            .pending_confirmed_fallback(key)
                            .map(hex::encode),
                    })
                } else if let Some(r) = self.replacements.get(key) {
                    serde_json::json!({
                        "commitment": hex::encode(key),
                        "status": "replaced",
                        "replaced_by": hex::encode(r.new),
                        "finalized": r.finalized,
                        "content_digest": hex::encode(r.content.digest),
                        "content_len": r.content.len,
                        "old_object_len": r.old_object_len,
                        "new_object_len": r.new_object_len,
                        "proposed_at_epoch": r.proposed_at,
                    })
                } else if let Some(t) = self.tombstones.get(key) {
                    serde_json::json!({
                        "commitment": hex::encode(key),
                        "status": "deleted",
                        "deleted_at_epoch": t.epoch,
                        "deleted_kind": t.kind.as_str(),
                    })
                } else {
                    serde_json::Value::Null
                }
            }
            BudQuery::Placement(key) => {
                let Some(o) = self.objects.get(key) else {
                    return self.query_json(&BudQuery::Object(*key));
                };
                let view = self.view(o);
                let mut n_full: u64 = 0;
                let mut n_mobile: u64 = 0;
                let mut total_full_symbols: u64 = 0;
                let mut total_mobile_symbols: u64 = 0;
                let holders: Vec<serde_json::Value> = view
                    .as_ref()
                    .map(|v| {
                        v.holder_symbols()
                            .into_iter()
                            .map(|(holder, (class, symbols))| {
                                match class {
                                    Class::Full => {
                                        n_full += 1;
                                        total_full_symbols =
                                            total_full_symbols.saturating_add(symbols);
                                    }
                                    Class::Mobile => {
                                        n_mobile += 1;
                                        total_mobile_symbols =
                                            total_mobile_symbols.saturating_add(symbols);
                                    }
                                }
                                serde_json::json!({
                                    "validator": hex::encode(holder),
                                    "class": class_name(class),
                                    "symbols": symbols,
                                    "health": health_name(v.health(&holder)),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let renewals: Vec<serde_json::Value> =
                    o.custody.renewals.iter().map(renewal_json).collect();
                serde_json::json!({
                    "commitment": hex::encode(key),
                    "status": "live",
                    "content_digest": hex::encode(o.record.content_id.digest),
                    "content_len": o.record.content_id.len,
                    "sealed": o.record.content_id.kind == ContentIdKind::Sealed,
                    "object_len": o.record.object_len,
                    "symbol_size": o.record.profile.symbol_size,
                    "segments": view.as_ref().map_or(0, View::segments),
                    "segments_root": hex::encode(o.record.segments_root),
                    "placed": o.custody.placement.is_some(),
                    "due_epoch": o.custody.due_epoch,
                    "custody_confirmed": o.custody_confirmed,
                    "expires_at_epoch": o.expires_at,
                    "segments_at_risk": self.segments_at_risk(key),
                    "n_full": n_full,
                    "n_mobile": n_mobile,
                    "total_full_symbols": total_full_symbols,
                    "total_mobile_symbols": total_mobile_symbols,
                    "active_symbols": total_full_symbols.saturating_add(total_mobile_symbols),
                    "user_physical_bytes": o.endowment.fee_record.user_physical_bytes,
                    "decentralization_physical_bytes": o.endowment.fee_record.decentralization_physical_bytes,
                    "total_physical_bytes": o.endowment.fee_record.total_physical_bytes(),
                    "holders": holders,
                    "renewals": renewals,
                })
            }
            BudQuery::Custody(validator) => {
                self.custody_page(validator, None, MAX_CUSTODY_PAGE, false)
            }
            BudQuery::Catalog(tag) => {
                self.catalogs
                    .get(tag)
                    .map_or(serde_json::Value::Null, |ptr| {
                        serde_json::json!({
                            "tag": hex::encode(tag),
                            "owner": hex::encode(ptr.owner),
                            "object": hex::encode(ptr.object),
                            "epoch": ptr.epoch,
                        })
                    })
            }
            BudQuery::Segment(key, segment) => {
                let Some(o) = self.objects.get(key) else {
                    return self.query_json(&BudQuery::Object(*key));
                };
                let roots = o.custody.roots_of(&o.record);
                let shares: Vec<serde_json::Value> = self
                    .segment_shares(key, *segment)
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "validator": hex::encode(s.share.validator),
                            "class": class_name(s.share.class),
                            "first_esi": s.share.first_esi,
                            "symbols": s.share.symbols,
                            "acked": s.acked,
                            "renewal": s.renewal.is_some(),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "commitment": hex::encode(key),
                    "status": "live",
                    "segment": segment,
                    "symbol_size": o.record.profile.symbol_size,
                    "roots": roots_json(&roots),
                    "shares": shares,
                })
            }
            BudQuery::Grant(tag) => {
                if let Some(row) = self.grants.get(tag) {
                    serde_json::json!({
                        "grant_tag": hex::encode(row.grant_tag),
                        "status": "active",
                        "capsule": hex::encode(row.capsule),
                        "row": hex::encode(row.to_bytes()),
                        "policy": row.policy.bits(),
                        "expires_at_epoch": row.expires_at_epoch,
                    })
                } else if self.revoked_grants.contains_key(tag) {
                    serde_json::json!({
                        "grant_tag": hex::encode(tag),
                        "status": "revoked",
                    })
                } else {
                    serde_json::Value::Null
                }
            }
            BudQuery::GrantAt(tag, current_epoch) => {
                if let Some(row) = self.grants.get(tag) {
                    let expired = row.expires_at_epoch <= *current_epoch;
                    serde_json::json!({
                        "grant_tag": hex::encode(row.grant_tag),
                        "status": if expired { "expired" } else { "active" },
                        "current_epoch": current_epoch,
                        "capsule": hex::encode(row.capsule),
                        "row": hex::encode(row.to_bytes()),
                        "policy": row.policy.bits(),
                        "expires_at_epoch": row.expires_at_epoch,
                    })
                } else if self.revoked_grants.contains_key(tag) {
                    serde_json::json!({
                        "grant_tag": hex::encode(tag),
                        "status": "revoked",
                        "current_epoch": current_epoch,
                    })
                } else {
                    serde_json::Value::Null
                }
            }
            BudQuery::Nft(nft) => {
                let Some((key, owner)) = self.nfts.get(nft) else {
                    return serde_json::Value::Null;
                };
                let mut obj = self.query_json(&BudQuery::Object(*key));
                if let Some(map) = obj.as_object_mut() {
                    map.insert("nft_id".to_string(), serde_json::json!(hex::encode(nft)));
                    map.insert(
                        "nft_owner".to_string(),
                        serde_json::json!(hex::encode(owner)),
                    );
                    if let Some((live_key, _)) = self.resolve_live_object(key) {
                        if live_key != *key {
                            map.insert(
                                "resolved_commitment".to_string(),
                                serde_json::json!(hex::encode(live_key)),
                            );
                        }
                    }
                } else {
                    obj = serde_json::json!({
                        "nft_id": hex::encode(nft),
                        "nft_owner": hex::encode(owner),
                        "commitment": hex::encode(key),
                        "status": "missing",
                    });
                }
                obj
            }
        }
    }

    /// Whether the registry is empty, including replacement redirects.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
            && self.public_index.is_empty()
            && self.nfts.is_empty()
            && self.tombstones.is_empty()
            && self.takedowns.is_empty()
            && self.retiring.is_empty()
            && self.declines.is_empty()
            && self.custody_credits.is_empty()
            && self.presence_ppm.is_empty()
            && self.forfeited_pool_total == 0
            && self.grants.is_empty()
            && self.revoked_grants.is_empty()
            && self.base_deps.is_empty()
            && self.validator_quotas.is_empty()
            && self.replacements.is_empty()
            && self.paid_views.is_empty()
            && self.retirements.is_empty()
            && self.party_records.is_empty()
            && self.party_nfts.is_empty()
            && self.epoch_roots.is_empty()
            && self.params == BudParams::default()
            && self.past_bounds.is_empty()
            && self.directory.holders().is_empty()
            && self.snapshots.is_empty()
            && self.epoch == 0
            && self.epoch_seed == [0u8; 32]
            && self.selection_seed == [0u8; 32]
            && self.book == CustodyBook::default()
            && self.shelf == VolumeBook::default()
            && self.reencode == ReencodeBook::default()
            && self.blind == BlindBook::default()
    }

    /// The registry state root over every serialized field, in deterministic order.
    #[must_use]
    pub fn state_root(&self) -> [u8; 32] {
        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(self.objects.len().saturating_add(1));
        // `obj/` sorts before `sections`: the order of `root_tree`.
        leaves.extend(self.objects.iter().map(|(key, o)| {
            o.root_of(|o| {
                let leaf = object_leaf(key, o);
                keyed_leaf(BUD_ROOT_TREE_DOMAIN, &object_leaf_key(key), &leaf)
            })
        }));
        leaves.push(keyed_leaf(
            BUD_ROOT_TREE_DOMAIN,
            b"sections",
            &self.sections_digest(),
        ));
        let root = root_of_leaves(BUD_ROOT_TREE_DOMAIN, leaves);
        // Every test that asks for a root checks the leaves kept against the
        // ones the objects give now.
        #[cfg(test)]
        if self.objects.len() < 64 {
            assert_eq!(root, self.root_tree().root());
        }
        root
    }

    /// The registry root as a keyed tree: one leaf per object
    /// (`obj/<key>`, [`object_leaf`]) and one leaf (`sections`) over every
    /// other index. An object record is therefore proven against `bud_root`
    /// with a logarithmic path ([`Self::prove_object`]).
    #[cfg(test)]
    fn root_tree(&self) -> crate::core::module_tree::KeyedMerkle {
        let mut tree = crate::core::module_tree::KeyedMerkle::new(BUD_ROOT_TREE_DOMAIN);
        for (k, o) in self.objects.iter() {
            tree.insert(object_leaf_key(k), object_leaf(k, o));
        }
        tree.insert(b"sections".to_vec(), self.sections_digest());
        tree
    }

    /// An object record proven against the registry root, for a light
    /// client that holds a finalized global header's `bud_root`.
    #[must_use]
    #[cfg(test)]
    pub fn prove_object(&self, key: &ObjectKey) -> Option<BudObjectInclusion> {
        let o = self.objects.get(key)?;
        let proof = self.root_tree().prove(&object_leaf_key(key))?;
        Some(BudObjectInclusion {
            key: *key,
            owner: o.owner,
            record: o.record.clone(),
            expires_at: o.expires_at,
            state_digest: object_state_digest(o),
            proof,
        })
    }

    /// The Key Release Board's state: its members' keys, the grants it holds
    /// and the consumptions it answers. The `key_release_v1` leaf of the
    /// Module Root Tree; an empty board gives the empty digest.
    #[must_use]
    pub fn key_release_root(&self) -> [u8; 32] {
        let mut acc = hash_fields_bytes(&[KEY_RELEASE_TAG, b"empty"]);
        let mut fold = |fields: &[&[u8]]| {
            let mut all: Vec<&[u8]> = vec![KEY_RELEASE_TAG, &acc];
            all.extend_from_slice(fields);
            acc = hash_fields_bytes(&all);
        };
        for (member, key) in &self.board_keys {
            let lane: &[u8] = match key.lane {
                Lane::A => b"A",
                Lane::B => b"B",
            };
            fold(&[b"board_key", member, lane, &key.kem_public]);
        }
        for (tag, members) in &self.board_grants {
            let named: Vec<u8> = members.concat();
            fold(&[b"board_grant", tag, &named]);
        }
        for (tag, c) in &self.consumptions {
            let reported: Vec<u8> = c.reported.concat();
            fold(&[
                b"consumption",
                tag,
                &c.payer,
                &c.ephemeral_public,
                &c.height.to_le_bytes(),
                &c.fee_atoms.to_le_bytes(),
                &reported,
                &c.paid.to_le_bytes(),
            ]);
        }
        acc
    }

    fn sections_digest(&self) -> [u8; 32] {
        let mut acc = hash_fields_bytes(&[REGISTRY_TAG, b"empty"]);
        let mut fold = |fields: &[&[u8]]| {
            let mut all: Vec<&[u8]> = vec![REGISTRY_TAG, &acc];
            all.extend_from_slice(fields);
            acc = hash_fields_bytes(&all);
        };
        // The exact index is consensus state after snapshot restoration. The
        // node-local Bloom filter that accelerates it is deliberately excluded.
        for (digest, keys) in self.public_index.iter() {
            // One fold frame per candidate: a single-candidate row folds the
            // exact bytes the single-value index folded, so every pre-change
            // root is byte-identical.
            for key in keys {
                fold(&[b"public_index", digest, key]);
            }
        }
        for (nft, (key, holder)) in &self.nfts {
            fold(&[b"nft", nft, key, holder]);
        }
        for (k, t) in &self.tombstones {
            fold(&[b"tomb", k, &t.epoch.to_le_bytes(), t.kind.tag()]);
        }
        for digest in &self.takedowns {
            fold(&[b"takedown", digest]);
        }
        for key in &self.retiring {
            fold(&[b"retiring", key]);
        }
        for ((d, v), until) in &self.declines {
            fold(&[b"decline", d, v, &until.to_le_bytes()]);
        }
        for (v, amt) in &self.custody_credits {
            fold(&[b"credit", v, &amt.to_le_bytes()]);
        }
        for (v, ppm) in &self.presence_ppm {
            fold(&[b"presence", v, &ppm.to_le_bytes()]);
        }
        if self.forfeited_pool_total > 0 {
            fold(&[b"forfeited", &self.forfeited_pool_total.to_le_bytes()]);
        }
        for (tag, row) in &self.grants {
            fold(&[b"grant", tag, &row.to_bytes()]);
        }
        for (tag, until) in &self.revoked_grants {
            fold(&[b"revoked_grant", tag, &until.to_le_bytes()]);
        }
        for (base, deps) in &self.base_deps {
            for dep in deps {
                fold(&[b"base_dep", base, dep]);
            }
        }
        for (validator, quota) in &self.validator_quotas {
            fold(&[b"quota", validator, &quota.to_le_bytes()]);
        }
        for (old, r) in &self.replacements {
            fold(&[
                b"repl",
                old,
                &r.new,
                &r.proposer,
                &r.content.digest,
                &r.content.len.to_le_bytes(),
                &r.old_object_len.to_le_bytes(),
                &r.new_object_len.to_le_bytes(),
                &r.proposed_at.to_le_bytes(),
                b"pub",
                &[u8::from(r.content.kind == ContentIdKind::Public)],
                &[u8::from(r.finalized)],
            ]);
        }
        for (receipt_id, pv) in &self.paid_views {
            fold(&[
                b"paid_view",
                receipt_id,
                &pv.payer,
                &pv.object,
                &pv.amount_atoms.to_le_bytes(),
                &pv.paid_at_epoch.to_le_bytes(),
                &[u8::from(pv.consumed)],
            ]);
        }
        for (tag, ptr) in &self.catalogs {
            fold(&[
                b"catalog",
                tag,
                &ptr.owner,
                &ptr.object,
                &ptr.epoch.to_le_bytes(),
            ]);
        }
        for ((owner, tag), p) in &self.pointers {
            fold(&[
                b"pointer",
                owner,
                tag,
                &p.serial.to_le_bytes(),
                &p.epoch.to_le_bytes(),
                p.row.as_flattened(),
            ]);
        }
        for (key, r) in &self.retirements {
            let burning = r.burning.map_or_else(Vec::new, |(n, h)| [n, h].concat());
            let successor = r.successor.map_or_else(Vec::new, |(s, at)| {
                [s.as_slice(), &at.to_le_bytes()].concat()
            });
            fold(&[
                b"retire",
                key,
                r.kind.tag(),
                &r.began_at.to_le_bytes(),
                &burning,
                &successor,
            ]);
            if r.mode == RetireMode::Handover {
                fold(&[b"retire_handover", key]);
            }
            for rb in &r.rebases {
                let settled = rb
                    .settled_at
                    .map_or_else(Vec::new, |e| e.to_le_bytes().to_vec());
                fold(&[b"rebase", key, &rb.old, &rb.new, &settled]);
            }
        }
        for (key, h) in &self.handovers {
            fold(&[b"handed_over", key, &h.epoch.to_le_bytes(), &h.from]);
        }
        for (key, m) in &self.maps {
            let bases: Vec<u8> = m.bases.iter().flatten().copied().collect();
            let parts: Vec<u8> = m.parts.iter().flat_map(|p| p.to_le_bytes()).collect();
            fold(&[b"map", key, &[m.depth], &bases, &parts]);
        }
        for (part, map) in &self.part_of {
            fold(&[b"part_of", part, map]);
        }
        for (i, (part, owner)) in self.cascade.iter().enumerate() {
            fold(&[b"cascade", &(i as u64).to_le_bytes(), part, owner]);
        }
        self.fold_party(&mut fold);
        for (epoch, root) in &self.epoch_roots {
            fold(&[b"epoch_root", &epoch.to_le_bytes(), root]);
        }
        // The sale book decides who is paid; it folds only when it holds
        // anything. The board has its own leaf (`key_release_root`).
        if !self.sales.is_empty() {
            fold(&[b"sales", &self.sales.digest()]);
        }
        if self.book != CustodyBook::default() {
            fold(&[b"custody_book", &self.book.digest()]);
        }
        if self.shelf != VolumeBook::default() {
            fold(&[b"volume_book", &self.shelf.digest()]);
        }
        if self.reencode != ReencodeBook::default() {
            fold(&[b"reencode_book", &self.reencode.digest()]);
        }
        if self.blind != BlindBook::default() {
            fold(&[b"blind_book", &self.blind.digest()]);
        }
        // Parameters and the custody directory are consensus state. Each
        // folds only when it differs from the empty registry, so a registry
        // without storage keeps its root.
        for (full, mobile) in &self.past_bounds {
            fold(&[b"bounds", &full.to_le_bytes(), &mobile.to_le_bytes()]);
        }
        if self.params != BudParams::default() {
            let bytes = bincode::serialize(&self.params).unwrap_or_default();
            fold(&[b"params", &bytes]);
        }
        if !self.directory.holders().is_empty() {
            fold(&[b"directory", &self.directory.digest()]);
        }
        for digest in self.snapshots.keys() {
            fold(&[b"snapshot", digest]);
        }
        if self.epoch != 0 || self.epoch_seed != [0u8; 32] {
            fold(&[b"epoch", &self.epoch.to_le_bytes(), &self.epoch_seed]);
        }
        if self.selection_seed != [0u8; 32] {
            fold(&[b"selection_seed", &self.selection_seed]);
        }
        acc
    }
}

/// Test fixtures shared by the B.U.D. modules.
#[cfg(test)]
impl BudRegistry {
    /// A directory of `n` Full custodians `[10 + i; 32]` with equal quota,
    /// in domain 0.
    pub(crate) fn full_directory(n: u8) -> Directory {
        Directory::new(
            (0..n)
                .map(|i| super::placement::Holder {
                    address: [10u8.wrapping_add(i); 32],
                    class: Class::Full,
                    quota_bytes: 1 << 40,
                    domain: 0,
                })
                .collect(),
        )
    }

    /// A registry whose directory holds `n` Full custodians
    /// ([`Self::full_directory`]).
    pub(crate) fn with_full_custodians(n: u8) -> Self {
        Self {
            directory: Self::full_directory(n),
            ..Self::default()
        }
    }

    /// Other accounts' view grants (ending at `until`) and catalog pointers,
    /// up to what the tables carry without a deposit.
    pub(crate) fn crowd_lasting_rows(&mut self, until: u64) {
        let id = |n: usize| hash_fields_bytes(&[b"crowd", &n.to_le_bytes()]);
        self.grants.extend((0..FREE_VIEW_GRANTS).map(|n| {
            let row = GrantRow {
                grant_tag: id(n),
                revoke_lock: [1; 32],
                capsule: [1; 32],
                expires_at_epoch: until,
                policy: GrantPolicy::DIRECT,
                opens_at_epoch: 0,
            };
            (id(n), row)
        }));
        let pointer = CatalogPointer {
            owner: [1; 32],
            object: [1; 32],
            epoch: 0,
        };
        self.catalogs
            .extend((0..FREE_CATALOGS).map(|n| (id(n), pointer)));
    }

    /// The step of open re-encodings alone, at `epoch`, over `n` Full
    /// custodians in `domains` domains.
    #[cfg(test)]
    pub(crate) fn step_reencodings_for_tests(&mut self, epoch: u64, n: u8, domains: u32) {
        self.epoch = epoch;
        self.selection_seed = [u8::try_from(epoch % 251).unwrap_or(0); 32];
        self.directory = Directory::new(
            Self::full_directory(n)
                .holders()
                .iter()
                .zip(0u32..)
                .map(|(h, i)| super::placement::Holder {
                    domain: (i % domains.max(1)),
                    ..*h
                })
                .collect(),
        );
        self.step_reencodings(epoch);
    }

    /// Take the object as lost, as a sweep of its holders would.
    #[cfg(test)]
    pub(crate) fn drop_for_tests(&mut self, key: &ObjectKey) {
        let epoch = self.epoch;
        self.drop_object(key, epoch, TombstoneKind::Expired);
    }

    /// Take the first placement of `key` as reported whole, as the epoch
    /// step does once every holder answered for it.
    #[cfg(test)]
    pub(crate) fn confirm_for_tests(&mut self, key: &ObjectKey) {
        if let Some(obj) = self.objects.get_mut(key) {
            obj.custody_confirmed = true;
        }
        self.confirm(key);
    }

    /// Open `audit` of `holder` on `key`, answerable through `deadline`.
    #[cfg(test)]
    pub(crate) fn open_audit(
        &mut self,
        key: &ObjectKey,
        holder: Address,
        audit: super::custody::Audit,
        deadline: u64,
    ) {
        if let Some(obj) = self.objects.get_mut(key) {
            obj.custody
                .audits
                .insert(holder, super::holdings::OpenAudit { audit, deadline });
        }
    }

    /// Mark `holder` lost in `key` since `epoch`.
    #[cfg(test)]
    pub(crate) fn mark_lost(&mut self, key: &ObjectKey, holder: Address, epoch: u64) {
        if let Some(obj) = self.objects.get_mut(key) {
            obj.custody
                .flags
                .insert(holder, HolderFlag::Lost { since: epoch });
        }
        self.note_unsettled(key);
    }

    /// Run the epoch step at the seed epoch of a record registered at
    /// `registered_at`, so its placement is drawn. Returns that epoch.
    pub(crate) fn place_pending(&mut self, registered_at: u64) -> u64 {
        let epoch = registered_at + self.params.placement.seed_lag_epochs;
        let directory = self.directory.clone();
        self.begin_epoch(epoch, [epoch as u8; 32], [epoch as u8; 32], directory);
        epoch
    }

    /// Register `record` for `owner` at `epoch`, draw its placement and have
    /// every holder acknowledge. A registry with no custodians installed
    /// gets the four Full custodians of [`Self::full_directory`] first.
    pub(crate) fn register_placed(
        &mut self,
        owner: Address,
        record: ObjectRecord,
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<Registered, RegistryError> {
        if self.directory.full_count() == 0 {
            self.directory = Self::full_directory(4);
        }
        let out = self.register_object(owner, record, epoch, lifetime_epochs)?;
        if let Registered::New(key) = out {
            self.ack_all(&key);
        }
        Ok(out)
    }

    /// Acknowledge every first-placement holder of `key`, drawing its
    /// placement first if it is still pending.
    pub(crate) fn ack_all(&mut self, key: &ObjectKey) {
        if let Some(due) = self
            .objects
            .get(key)
            .filter(|o| o.custody.placement.is_none())
            .map(|o| o.custody.due_epoch)
        {
            let directory = self.directory.clone();
            self.begin_epoch(due, [due as u8; 32], [due as u8; 32], directory);
        }
        let holders = self
            .objects
            .get(key)
            .and_then(|o| self.view(o))
            .map(|v| v.first_holders())
            .unwrap_or_default();
        for h in holders {
            let _ = self.ack(key, &h);
            // The second placement rule acknowledges an epoch, not an object.
            for (epoch, _, said) in self.epochs_to_ack(&h) {
                if said.is_none() {
                    let _ = self.ack_epoch(&h, epoch, Vec::new());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::limits::{BudLimits, Profile};
    use super::super::pipeline::{prepare_public_upload, PreparedUpload};
    use super::*;

    const P: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    /// The rebase rule: the successor-rebase retirement runs under it.
    fn under_rebase(r: &mut BudRegistry) {
        let mut params = *r.params();
        params.reference.retire_mode = RetireMode::Rebase;
        r.set_params(params);
    }

    fn addr(b: u8) -> Address {
        [b; 32]
    }

    /// A direct grant for `(nft, nonce)` on `object`, sealed to a fixed
    /// grantee: the row, its capsule bytes and its revocation secret.
    fn grant_for(
        nft: &NftId,
        nonce: &[u8; 32],
        object: &ObjectKey,
        expires_at_epoch: u64,
        epoch: u64,
    ) -> (GrantRow, Vec<u8>, [u8; 32]) {
        use super::super::content_id::ContentKey;
        use super::super::grants::{
            build_grant, compute_grant_tag, Capsule, GrantPolicy, GrantTerms,
        };
        let grantee = crate::crypto::hpke::HpkeKeyPair::from_seed(&[0x66u8; 32]).unwrap();
        let tag = compute_grant_tag(nft, nonce);
        let capsule =
            Capsule::direct(grantee.public_key(), &tag, object, &ContentKey([0x77; 32])).unwrap();
        let secret = super::super::keys::derive_grant_revoke_secret(&[0x44; 32], nft, nonce);
        let terms = GrantTerms {
            revoke_secret: &secret,
            capsule: &capsule,
            policy: GrantPolicy::DIRECT,
            expires_at_epoch,
            opens_at_epoch: 0,
        };
        let (row, bytes) = build_grant(nft, nonce, &terms, epoch).unwrap();
        (row, bytes, secret)
    }

    #[test]
    fn a_record_above_the_symbol_ceiling_is_refused_at_registration() {
        let mut r = BudRegistry::with_full_custodians(4);
        let content: Vec<u8> = (0u16..1500).map(|i| (i.wrapping_mul(29)) as u8).collect();
        let mut up = upload(&content);
        up.record.symbols_per_segment = super::super::pipeline::MAX_SYMBOLS_PER_SEGMENT + 1;
        let err = placed(&mut r, addr(1), up.record, 0, 100)
            .expect_err("a placement row above the ceiling must be refused");
        assert!(matches!(err, RegistryError::BadPlacement(_)));
    }

    /// The symbols a segment commits on a chain with default parameters.
    fn space() -> u32 {
        super::super::pipeline::committed_symbols(&P, &BudParams::default()).unwrap()
    }

    /// Upload content committing the default repair space.
    fn upload(content: &[u8]) -> PreparedUpload {
        prepare_public_upload(content, &P, &BudLimits::default(), space()).unwrap()
    }

    /// A sealed upload: sealed dependencies are the ones bound to one owner.
    fn sealed(content: &[u8], salt: u8) -> PreparedUpload {
        let ck = super::super::keys::derive_object_content_key(&[salt; 32], 1);
        super::super::pipeline::prepare_sealed_upload(
            content,
            &ck,
            [salt; 32],
            &P,
            &BudLimits::default(),
            space(),
        )
        .unwrap()
    }

    /// Register `record`, then run the epoch step of its seed epoch so its
    /// placement is drawn over the four Full custodians `[10..=13; 32]`.
    fn placed(
        r: &mut BudRegistry,
        owner: Address,
        record: ObjectRecord,
        epoch: u64,
        lifetime: u64,
    ) -> Result<Registered, RegistryError> {
        let out = r.register_object(owner, record, epoch, lifetime)?;
        r.place_pending(epoch);
        Ok(out)
    }

    fn assert_entry_changes_root(
        label: &str,
        registry: &BudRegistry,
        key: &ObjectKey,
        change: impl FnOnce(&mut ObjectEntry),
    ) {
        let mut changed = registry.clone();
        change(changed.objects.get_mut(key).unwrap());
        assert_ne!(changed.state_root(), registry.state_root(), "{label}");
    }

    #[test]
    fn registry_root_commits_reference_authority_and_exact_index() {
        let upload = upload(b"bound reference");
        let key = upload.record.commitment;
        let digest = upload.record.content_id.digest;
        let mut registry = BudRegistry::with_full_custodians(4);
        placed(&mut registry, addr(1), upload.record, 0, 10).unwrap();
        for h in [10u8, 11, 12, 13] {
            registry.ack(&key, &addr(h)).unwrap();
        }

        let mut alice = registry.clone();
        let mut bob = registry.clone();
        alice
            .bind_nft([9; 32], addr(1), Some(addr(1)), &key)
            .unwrap();
        bob.bind_nft([9; 32], addr(8), Some(addr(8)), &key).unwrap();
        assert_ne!(alice.state_root(), bob.state_root());
        assert!(alice.burn_reference(&[9; 32], &addr(1), 1).is_ok());
        assert_eq!(
            bob.burn_reference(&[9; 32], &addr(1), 1),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(
            bob.burn_reference(&[9; 32], &addr(8), 1),
            Ok(false),
            "a non-owner unbinds its sole reference and deletes nothing"
        );
        assert!(bob.object(&key).is_some());
        assert_eq!(bob.tombstone(&key), None);

        let mut without_index = registry.clone();
        without_index.public_index.remove(&digest);
        assert_ne!(without_index.state_root(), registry.state_root());

        // Every custody field the epoch step reads is under the root.
        assert_entry_changes_root("segments root", &registry, &key, |e| {
            e.record.segments_root[0] ^= 1;
        });
        assert_entry_changes_root("holder flag", &registry, &key, |e| {
            e.custody.flags.insert(
                addr(10),
                HolderFlag::Suspect {
                    since: 1,
                    misses: 1,
                },
            );
        });
        assert_entry_changes_root("repair cursor", &registry, &key, |e| {
            e.custody.cursors.insert(0, 99);
        });
        assert_entry_changes_root("expiry", &registry, &key, |e| e.expires_at += 1);

        // Even an inconsistent snapshot must not hide orphaned state.
        let empty = BudRegistry::with_full_custodians(4);
        let mut orphan_nft = empty.clone();
        orphan_nft.nfts.insert([9; 32], (key, addr(7)));
        assert!(!orphan_nft.is_empty());
        assert_ne!(orphan_nft.state_root(), empty.state_root());
        let mut orphan_index = empty.clone();
        orphan_index.public_index.admit(digest, key);
        assert!(!orphan_index.is_empty());
        assert_ne!(orphan_index.state_root(), empty.state_root());
    }

    #[test]
    fn registry_root_survives_snapshot_and_index_rebuild() {
        let upload = upload(b"snapshot root");
        let key = upload.record.commitment;
        let mut registry = BudRegistry::with_full_custodians(4);
        placed(&mut registry, addr(1), upload.record, 0, 10).unwrap();
        registry
            .bind_nft([9; 32], addr(7), Some(addr(7)), &key)
            .unwrap();
        registry.ack(&key, &addr(10)).unwrap();

        let snapshot = serde_json::to_vec(&registry).unwrap();
        let restored: BudRegistry = serde_json::from_slice(&snapshot).unwrap();
        assert_eq!(registry, restored);
        assert_eq!(registry.state_root(), restored.state_root());
    }

    #[test]
    fn register_bind_burn_deletes_at_zero_references() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"public content");
        let key = up.record.commitment;
        assert_eq!(
            placed(&mut r, addr(1), up.record.clone(), 0, 100),
            Ok(Registered::New(key))
        );
        r.ack_all(&key);
        r.bind_nft([1; 32], addr(1), Some(addr(1)), &key).unwrap();
        r.bind_nft([2; 32], addr(2), Some(addr(2)), &key).unwrap();
        assert_eq!(r.refcount(&key), 2);
        assert_eq!(
            r.bind_nft([2; 32], addr(2), Some(addr(2)), &key),
            Err(RegistryError::NftAlreadyBound)
        );
        assert_eq!(
            r.burn_reference(&[1; 32], &addr(2), 5),
            Err(RegistryError::NotAuthorized)
        );
        // A non-owner holding a reference only unbinds it: the reference is
        // self-declared, so it is not authority over the object.
        assert_eq!(r.burn_reference(&[2; 32], &addr(2), 5), Ok(false));
        assert_eq!(r.refcount(&key), 1);
        assert!(r.object(&key).is_some());
        assert_eq!(r.tombstone(&key), None);
        // The owner's second NFT only unbinds; its last one deletes.
        r.bind_nft([3; 32], addr(1), Some(addr(1)), &key).unwrap();
        assert_eq!(r.burn_reference(&[1; 32], &addr(1), 6), Ok(false));
        assert_eq!(r.burn_reference(&[3; 32], &addr(1), 6), Ok(true));
        assert!(r.object(&key).is_none());
        assert_eq!(r.tombstone(&key), Some(6));
        assert_eq!(
            r.tombstone_record(&key).map(|t| t.kind),
            Some(TombstoneKind::OwnerDeleted)
        );
        // The deleted object takes no new reference...
        assert_eq!(
            r.bind_nft([3; 32], addr(1), Some(addr(1)), &key),
            Err(RegistryError::Tombstoned)
        );
        // ...but the deletion keeps no one from uploading the content again:
        // a new record, a new owner, a new fee.
        assert_eq!(
            placed(&mut r, addr(4), up.record, 7, 100),
            Ok(Registered::New(key))
        );
        assert_eq!(r.object(&key).map(|o| o.owner), Some(addr(4)));
        assert_eq!(r.tombstone(&key), None);
    }

    #[test]
    fn an_nft_moves_between_objects_and_only_its_binder_moves_it() {
        let mut r = BudRegistry::with_full_custodians(4);
        let first = upload(b"the first copy").record;
        let second = upload(b"the second copy").record;
        let (a, b) = (first.commitment, second.commitment);
        placed(&mut r, addr(1), first, 0, 100).unwrap();
        placed(&mut r, addr(1), second, 0, 100).unwrap();
        r.bind_nft([4; 32], addr(1), Some(addr(1)), &a).unwrap();
        assert_eq!(
            r.move_nft([4; 32], addr(2), Some(addr(2)), &b),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(
            r.move_nft([4; 32], addr(1), None, &b),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(
            r.move_nft([5; 32], addr(1), Some(addr(1)), &b),
            Err(RegistryError::UnknownObject)
        );
        assert!(matches!(
            r.move_nft([4; 32], addr(1), Some(addr(1)), &a),
            Err(RegistryError::BadRecord(_))
        ));
        let root = r.state_root();
        assert_eq!(r.move_nft([4; 32], addr(1), Some(addr(1)), &b), Ok(a));
        assert_ne!(r.state_root(), root);
        assert_eq!(r.nft_object(&[4; 32]), Some(b));
        assert_eq!(r.refcount(&a), 0);
        assert_eq!(r.refcount(&b), 1);
        // A refused move leaves the binding where it was.
        assert_eq!(
            r.move_nft([4; 32], addr(1), Some(addr(1)), &[0xEE; 32]),
            Err(RegistryError::UnknownObject)
        );
        assert_eq!(r.nft_object(&[4; 32]), Some(b));
    }

    #[test]
    fn a_pointer_moves_only_onto_an_object_that_names_its_previous() {
        let mut r = BudRegistry::with_full_custodians(4);
        let own: Vec<ObjectKey> = (0..70u32)
            .map(|n| {
                let record = upload(format!("value {n}").as_bytes()).record;
                let key = record.commitment;
                // The latest lives longest.
                placed(&mut r, addr(1), record, 0, 100 + u64::from(n)).unwrap();
                key
            })
            .collect();
        let (owner, tag) = (addr(1), [3; 32]);
        let refused = |e: Result<(), RegistryError>| matches!(e, Err(RegistryError::BadRecord(_)));
        r.params.activation.pointer_1 = None;
        assert!(refused(r.set_pointer(tag, owner, &own[0], None, 1)));
        r.params.activation.pointer_1 = Some(1);
        assert!(refused(r.set_pointer(tag, owner, &own[0], None, 0)));
        assert!(refused(r.set_pointer([0; 32], owner, &own[0], None, 1)));
        assert!(refused(r.set_pointer(tag, owner, &own[0], Some(own[1]), 1)));
        assert_eq!(
            r.set_pointer(tag, addr(2), &own[0], None, 1),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(
            r.set_pointer(tag, owner, &[0xEE; 32], None, 1),
            Err(RegistryError::UnknownObject)
        );
        let root = r.state_root();
        r.set_pointer(tag, owner, &own[0], None, 1).unwrap();
        assert_ne!(r.state_root(), root);
        // Neither no name nor a wrong one moves it, nor does the same value.
        assert!(refused(r.set_pointer(tag, owner, &own[1], None, 1)));
        assert!(refused(r.set_pointer(tag, owner, &own[1], Some(own[2]), 1)));
        assert!(refused(r.set_pointer(tag, owner, &own[0], Some(own[0]), 1)));
        for n in 1..64 {
            r.set_pointer(tag, owner, &own[n], Some(own[n - 1]), 1)
                .unwrap();
        }
        // A reader takes what it lacks; one from elsewhere takes the row.
        let (p, values) = r.since(&owner, &tag, Some(&own[61])).unwrap();
        assert_eq!((p.serial, values), (63, &own[62..64]));
        assert!(r.since(&owner, &tag, Some(&own[63])).unwrap().1.is_empty());
        assert_eq!(r.since(&owner, &tag, Some(&[9; 32])).unwrap().1.len(), 64);
        // The same tag of another account is another pointer.
        assert!(r.pointer(&addr(2), &tag).is_none());

        // The snapshot carries it.
        let copy: BudRegistry = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(copy.state_root(), r.state_root());
        // It goes with the last object it named.
        r.expire(163);
        assert!(r.pointer(&owner, &tag).is_some(), "its last paid epoch");
        r.expire(164);
        assert!(r.pointer(&owner, &tag).is_none());
        assert!(r.pointers.is_empty());
        r.set_pointer(tag, owner, &own[69], None, 164).unwrap();
        assert_eq!(r.pointer(&owner, &tag).unwrap().serial, 0);
    }

    #[test]
    fn a_cold_reader_starts_from_the_last_whole_version() {
        let mut r = BudRegistry::with_full_custodians(4);
        r.params.activation.pointer_1 = Some(0);
        let (owner, tag) = (addr(1), [3; 32]);
        let mut prev = None;
        let mut row = Vec::new();
        for n in 0..70u32 {
            let record = upload(format!("version {n}").as_bytes()).record;
            let key = record.commitment;
            placed(&mut r, owner, record, 0, 100).unwrap();
            r.set_pointer(tag, owner, &key, prev, 0).unwrap();
            prev = Some(key);
            row.push(key);
        }
        // Version 64 is whole: a cold reader starts there, and so does one
        // whose version is older than it.
        for have in [None, Some(&row[10]), Some(&row[63])] {
            assert_eq!(r.since(&owner, &tag, have).unwrap().1, &row[64..]);
        }
        assert_eq!(r.since(&owner, &tag, Some(&row[66])).unwrap().1, &row[67..]);
    }

    #[test]
    fn a_reader_with_the_pointer_alone_finds_every_row() {
        use crate::bud::table::{public_tag, table_id, Change, Shape, Table};
        let mut r = BudRegistry::with_full_custodians(4);
        r.params.activation.pointer_1 = Some(0);
        let (owner, tag) = (addr(1), public_tag("readings"));
        let id = table_id(&owner, &tag);
        let mut writer = Table::new(id, Shape::Rows);
        let mut stored: BTreeMap<ObjectKey, Vec<u8>> = BTreeMap::new();
        for n in 0..150u32 {
            let row = Change::Row(format!("reading {n}").into_bytes());
            let value = writer.next(&[row]).unwrap();
            let up = upload(&value);
            let key = up.record.commitment;
            placed(&mut r, owner, up.record, 0, 100).unwrap();
            let prev = writer.at().map(|(k, _)| k);
            r.set_pointer(tag, owner, &key, prev, 0).unwrap();
            writer.apply(key, &value).unwrap();
            stored.insert(key, value);
        }
        // The account and the name are all the reader has.
        let mut reader = Table::new(id, Shape::Rows);
        let (_, values) = r.since(&owner, &tag, None).unwrap();
        assert_eq!(values.len(), 150 - 128);
        for value in values {
            reader.apply(*value, &stored[value]).unwrap();
        }
        assert_eq!(reader, writer);
        assert_eq!(reader.rows().len(), 150);
    }

    #[test]
    fn a_catalog_pointer_belongs_to_its_first_setter() {
        let mut r = BudRegistry::with_full_custodians(4);
        let public = upload(b"not a catalog").record;
        placed(&mut r, addr(1), public.clone(), 0, 100).unwrap();
        assert!(matches!(
            r.set_catalog([3; 32], addr(1), &public.commitment, 1),
            Err(RegistryError::BadRecord(_))
        ));
        let sealed = crate::bud::pipeline::prepare_sealed_upload(
            b"catalog bytes",
            &crate::bud::content_id::ContentKey([2; 32]),
            [6; 32],
            &P,
            &BudLimits::default(),
            space(),
        )
        .unwrap()
        .record;
        let key = sealed.commitment;
        placed(&mut r, addr(1), sealed, 0, 100).unwrap();
        assert_eq!(
            r.set_catalog([3; 32], addr(2), &key, 1),
            Err(RegistryError::NotAuthorized)
        );
        assert!(matches!(
            r.set_catalog([0; 32], addr(1), &key, 1),
            Err(RegistryError::BadRecord(_))
        ));
        let root = r.state_root();
        r.set_catalog([3; 32], addr(1), &key, 2).unwrap();
        assert_ne!(r.state_root(), root);
        assert_eq!(
            r.catalog(&[3; 32]).map(|p| (p.owner, p.object, p.epoch)),
            Some((addr(1), key, 2))
        );
        assert_eq!(
            r.query_json(&BudQuery::Catalog([3; 32]))["object"],
            hex::encode(key)
        );
        assert!(r.query_json(&BudQuery::Catalog([4; 32])).is_null());
    }

    #[test]
    fn public_content_is_deduplicated_and_sealed_never_reads_the_index() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"same bytes");
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record.clone(), 0, 10).unwrap();
        // Before custody confirmation, an unacked upload does not hijack public_index.
        assert!(r.public_object(&up.record.content_id.digest).is_none());
        let mut rival = up.record.clone();
        rival.commitment = [0xEF; 32];
        assert_eq!(
            placed(&mut r, addr(9), rival, 0, 10),
            Ok(Registered::New([0xEF; 32]))
        );
        for h in [10u8, 11, 12, 13] {
            r.ack(&key, &addr(h)).unwrap();
        }
        assert_eq!(r.public_object(&up.record.content_id.digest), Some(key));
        let root = r.state_root();
        // A second upload of the same confirmed public content stores
        // nothing: same bytes carry the same commitment. (Registered alone:
        // an epoch's placement pass is a write of its own.)
        assert_eq!(
            r.register_object(addr(2), up.record.clone(), 1, 10),
            Ok(Registered::Deduplicated(key))
        );
        assert_eq!(r.state_root(), root, "a dedup writes nothing");
        // A registrant claiming the same digest over DIFFERENT bytes is not
        // absorbed into the standing copy: dedup binds to the commitment,
        // not to the declared digest alone.
        let mut imposter = up.record.clone();
        imposter.commitment = [0xEE; 32];
        assert_eq!(
            placed(&mut r, addr(2), imposter, 1, 10),
            Ok(Registered::New([0xEE; 32]))
        );
        // Sealed content with the same digest bypasses the public index.
        let mut sealed = up.record;
        sealed.content_id.kind = ContentIdKind::Sealed;
        sealed.commitment = [0xDD; 32];
        // Sealed content never carries the public sketch a base is found by.
        sealed.reference.sketch = None;
        assert_eq!(
            placed(&mut r, addr(3), sealed, 1, 10),
            Ok(Registered::New([0xDD; 32]))
        );
    }

    /// Design rule D-1: with a correct committed copy standing, resolution
    /// of its digest is never permanently blocked - a squatter costs one
    /// extra candidate, never the content.
    #[test]
    fn a_squatter_cannot_keep_the_true_copy_out_of_resolution() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"the real bytes");
        let digest = up.record.content_id.digest;
        let true_key = up.record.commitment;
        // The squatter claims the digest first, over different bytes, and
        // fully confirms custody of its own object.
        let mut squat = up.record.clone();
        squat.commitment = [0xAA; 32];
        placed(&mut r, addr(9), squat, 0, 10).unwrap();
        for h in [10u8, 11, 12, 13] {
            r.ack(&[0xAA; 32], &addr(h)).unwrap();
        }
        assert_eq!(r.public_candidates(&digest), &[[0xAA; 32]]);
        // The true copy is NOT absorbed into the squatter's object...
        assert_eq!(
            placed(&mut r, addr(1), up.record.clone(), 0, 10),
            Ok(Registered::New(true_key))
        );
        for h in [10u8, 11, 12, 13] {
            r.ack(&true_key, &addr(h)).unwrap();
        }
        // ...and it STANDS in the candidate row next to the squatter.
        assert!(r.public_candidates(&digest).contains(&true_key));
        // Reader-verified selection: a later copy of the same bytes binds to
        // the true candidate by commitment, whatever the squatter holds.
        assert_eq!(
            placed(&mut r, addr(2), up.record, 1, 10),
            Ok(Registered::Deduplicated(true_key))
        );
        // The takedown of this digest clears every candidate.
        r.takedown(&digest, 11);
        assert!(r.public_candidates(&digest).is_empty());
    }

    /// Design rule: a full row evicts its weakest candidate for a
    /// custody-complete newcomer, deterministically; when all three fully
    /// stand, the newcomer waits and the row does not move.
    #[test]
    fn a_full_candidate_row_evicts_by_quality_and_never_by_arrival() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"contested digest");
        let digest = up.record.content_id.digest;
        for n in 1u8..=3 {
            let mut rec = up.record.clone();
            rec.commitment = [n; 32];
            placed(&mut r, addr(n), rec, 0, 10).unwrap();
            for h in [10u8, 11, 12, 13] {
                r.ack(&[n; 32], &addr(h)).unwrap();
            }
        }
        assert_eq!(
            r.public_candidates(&digest),
            &[[1u8; 32], [2u8; 32], [3u8; 32]]
        );
        // One candidate degrades: a share is lost.
        if let Some(entry) = r.objects.get_mut(&[2u8; 32]) {
            entry
                .custody
                .flags
                .insert(addr(10), HolderFlag::Lost { since: 3 });
        }
        // A custody-complete newcomer takes the degraded slot...
        let mut rec = up.record.clone();
        rec.commitment = [4u8; 32];
        placed(&mut r, addr(4), rec, 0, 10).unwrap();
        for h in [10u8, 11, 12, 13] {
            r.ack(&[4u8; 32], &addr(h)).unwrap();
        }
        assert_eq!(
            r.public_candidates(&digest),
            &[[1u8; 32], [3u8; 32], [4u8; 32]],
            "the lost-share candidate leaves; canonical order holds"
        );
        // ...and with all three fully standing, the next newcomer waits.
        let mut rec = up.record;
        rec.commitment = [5u8; 32];
        placed(&mut r, addr(5), rec, 0, 10).unwrap();
        for h in [10u8, 11, 12, 13] {
            r.ack(&[5u8; 32], &addr(h)).unwrap();
        }
        assert_eq!(
            r.public_candidates(&digest),
            &[[1u8; 32], [3u8; 32], [4u8; 32]],
            "a row of fully standing candidates does not move"
        );
    }

    #[test]
    fn bad_placements_and_lifetimes_are_refused_without_writing() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"x");
        let empty = r.state_root();
        assert_eq!(
            placed(&mut r, addr(1), up.record.clone(), 0, 0),
            Err(RegistryError::BadLifetime)
        );
        // An end past the last epoch is named as the overflow it is.
        assert_eq!(
            placed(&mut r, addr(1), up.record.clone(), u64::MAX, 1),
            Err(RegistryError::LifetimeOverflow)
        );
        let mut roots = up.record.clone();
        roots.segments_root = [0; 32];
        assert_eq!(
            placed(&mut r, addr(1), roots, 0, 10),
            Err(RegistryError::BadRecord("zero segments root"))
        );
        // Three full holders are below the floor of four: refused.
        let mut thin = BudRegistry::with_full_custodians(3);
        let thin_root = thin.state_root();
        assert_eq!(
            thin.register_object(addr(1), up.record.clone(), 0, 10),
            Err(RegistryError::NotEnoughHolders { full: 3, needed: 4 })
        );
        assert_eq!(thin.state_root(), thin_root);
        assert_eq!(r.state_root(), empty, "refusals write nothing");
        r.decline(addr(12), &up.record.content_id, 0).unwrap();
        let after_decline = r.state_root();
        assert_ne!(empty, after_decline);
        // A holder that declined the content takes none of it: the shares
        // the rule drew for it go elsewhere as soon as it is placed.
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 10).unwrap();
        let o = r.object(&key).unwrap();
        assert!(o.custody.is_lost(&addr(12)));
        assert!(o
            .custody
            .renewals
            .iter()
            .all(|n| n.share.validator != addr(12)));
    }

    #[test]
    fn expiry_and_renewal() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"lease");
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 10).unwrap();
        r.ack_all(&key);
        assert_eq!(r.renew(&key, 5), Ok(15));
        assert!(r.expire(15).is_empty());
        assert_eq!(r.expire(16), vec![key]);
        assert_eq!(r.tombstone(&key), Some(16));
        assert_eq!(r.renew(&key, 1), Err(RegistryError::UnknownObject));
    }

    #[test]
    fn unconfirmed_squatter_cannot_block_real_owner_or_poison_tombstone() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"victim content");
        let raw_key = up.record.commitment;
        let squatter = addr(99);
        let victim = addr(1);

        // Squatter pre-registers the commitment for 1 epoch without ever confirming custody.
        assert_eq!(
            placed(&mut r, squatter, up.record.clone(), 0, 1),
            Ok(Registered::New(raw_key))
        );

        // Victim registering the same commitment while squatter is unconfirmed
        // succeeds immediately under a claimant-scoped key instead of being blocked.
        let Registered::New(victim_key) = placed(&mut r, victim, up.record.clone(), 0, 100)
            .expect("victim must not be blocked by unconfirmed squatter")
        else {
            panic!("expected fresh claimant-scoped registration for victim");
        };
        assert_ne!(victim_key, raw_key);

        // Victim's validators confirm custody; victim wins public_index.
        r.ack_all(&victim_key);
        assert_eq!(
            r.public_object(&up.record.content_id.digest),
            Some(victim_key)
        );

        // When squatter's unconfirmed registration expires, it writes NO tombstone
        // on `raw_key` so the commitment is never poisoned.
        let expired = r.expire(2);
        assert_eq!(expired, vec![raw_key]);
        assert_eq!(r.tombstone(&raw_key), None);
        assert!(r.object(&victim_key).is_some());
    }

    #[test]
    fn security_gates_enforce_content_ceiling_sealed_bind_nft_grant_signer_and_public_index() {
        use super::super::keys::derive_object_content_key;
        use super::super::pipeline::prepare_sealed_upload;

        let mut r = BudRegistry::with_full_custodians(4);
        let mut big_up = upload(b"ceiling check");
        big_up.record.object_len = BudLimits::TESTNET.max_object_bytes + 1;
        assert!(matches!(
            placed(&mut r, addr(1), big_up.record, 0, 10),
            Err(RegistryError::BadRecord(_))
        ));

        // Non-owner cannot bind an NFT to someone else's sealed object.
        let owner = addr(1);
        let attacker = addr(9);
        let owner_secret = [0x44u8; 32];
        let content_key = derive_object_content_key(&owner_secret, 1);
        let sealed_up = prepare_sealed_upload(
            b"sealed private object",
            &content_key,
            [0x11; 32],
            &P,
            &BudLimits::default(),
            space(),
        )
        .unwrap();
        let sealed_key = sealed_up.record.commitment;
        placed(&mut r, owner, sealed_up.record, 0, 10).unwrap();
        assert_eq!(
            r.bind_nft([0x77; 32], attacker, Some(attacker), &sealed_key),
            Err(RegistryError::NotAuthorized)
        );
        r.bind_nft([0x77; 32], owner, Some(owner), &sealed_key)
            .unwrap();

        // IssueViewGrant refuses non-holder signers and mismatched grant tags.
        let nonce = [0x22u8; 32];
        let (row, capsule, _) = grant_for(&[0x77; 32], &nonce, &sealed_key, 10, 1);
        assert_eq!(
            r.issue_view_grant(&[0x77; 32], &nonce, &attacker, (row, &capsule), 1),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(
            r.issue_view_grant(&[0x77; 32], &[0x23u8; 32], &owner, (row, &capsule), 1),
            Err(RegistryError::Grant(GrantBudError::InvalidGrantTag))
        );
        // A capsule that is not the one the row commits to is refused.
        let (_, other_capsule, _) = grant_for(&[0x77; 32], &[0x24u8; 32], &sealed_key, 10, 1);
        assert_eq!(
            r.issue_view_grant(&[0x77; 32], &nonce, &owner, (row, &other_capsule), 1),
            Err(RegistryError::Grant(GrantBudError::CapsuleMismatch))
        );
        r.issue_view_grant(&[0x77; 32], &nonce, &owner, (row, &capsule), 1)
            .unwrap();

        // An already-confirmed public_index entry is not evicted when a
        // second upload confirms: both stand as candidates and a reader
        // takes the one whose commitment opens over the bytes.
        let pub_up = upload(b"canonical public bytes");
        let first_key = pub_up.record.commitment;
        placed(&mut r, addr(1), pub_up.record.clone(), 0, 10).unwrap();
        let mut second = pub_up.record.clone();
        second.commitment = [0x9A; 32];
        placed(&mut r, addr(2), second, 0, 10).unwrap();
        for h in 10..=13u8 {
            r.ack(&first_key, &addr(h)).unwrap();
        }
        assert_eq!(
            r.public_object(&pub_up.record.content_id.digest),
            Some(first_key)
        );
        for h in 10..=13u8 {
            r.ack(&[0x9A; 32], &addr(h)).unwrap();
        }
        let candidates = r.public_candidates(&pub_up.record.content_id.digest);
        assert!(
            candidates.contains(&first_key),
            "an existing confirmed public_index candidate must not be evicted"
        );
        assert!(candidates.contains(&[0x9A; 32]));
    }

    #[test]
    fn bind_nft_refuses_unverified_and_third_party_nft_owners() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"nft ownership guard");
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 50).unwrap();

        let root_before = r.state_root();
        let nft_id = [0x44; 32];
        assert_eq!(
            r.bind_nft(nft_id, addr(2), None, &key),
            Err(RegistryError::NotAuthorized),
            "unresolvable NFT id must be refused"
        );
        assert_eq!(
            r.bind_nft(nft_id, addr(2), Some(addr(1)), &key),
            Err(RegistryError::NotAuthorized),
            "non-owner cannot squat another holder's NFT id"
        );
        assert_eq!(r.state_root(), root_before);

        r.bind_nft(nft_id, addr(1), Some(addr(1)), &key).unwrap();
        assert_eq!(r.refcount(&key), 1);
    }

    #[test]
    fn paid_view_receipts_expire_and_drop_with_their_object() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"paid view pruning");
        let key = up.record.commitment;
        let lifetime = BudParams::default()
            .paid_view_retention_epochs()
            .saturating_mul(2)
            .saturating_add(10);
        placed(&mut r, addr(1), up.record, 1, lifetime).unwrap();

        let receipt_id = [0xA1; 32];
        let receipt = PaidViewReceipt {
            payer: addr(2),
            object: key,
            receipt_id,
            fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS,
        };
        r.record_paid_view(addr(2), key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 5)
            .unwrap();
        assert!(r.verify_paid_view(&receipt));

        // Still valid at the retention boundary.
        r.expire(5 + BudParams::default().paid_view_retention_epochs());
        assert!(r.verify_paid_view(&receipt));

        // Pruned once past BudParams::default().paid_view_retention_epochs().
        let root_with_receipt = r.state_root();
        r.expire(6 + BudParams::default().paid_view_retention_epochs());
        assert!(!r.verify_paid_view(&receipt));
        assert!(r.paid_views.is_empty());
        assert_ne!(r.state_root(), root_with_receipt);

        // Receipts for a deleted object are dropped immediately on deletion.
        let second_id = [0xA2; 32];
        let second = PaidViewReceipt {
            payer: addr(3),
            object: key,
            receipt_id: second_id,
            fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS,
        };
        r.record_paid_view(
            addr(3),
            key,
            second_id,
            MIN_PAID_VIEW_FEE_ATOMS,
            7 + BudParams::default().paid_view_retention_epochs(),
        )
        .unwrap();
        assert!(r.verify_paid_view(&second));
        r.expire(1 + lifetime + 1);
        assert!(r.object(&key).is_none());
        assert!(!r.verify_paid_view(&second));
        assert!(r.paid_views.is_empty());
    }

    #[test]
    fn paid_view_receipts_cap_per_payer_and_reap_stale_entries() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"payer cap and eager reaping");
        let key = up.record.commitment;
        let lifetime = BudParams::default()
            .paid_view_retention_epochs()
            .saturating_mul(2)
            .saturating_add(20);
        placed(&mut r, addr(1), up.record, 1, lifetime).unwrap();

        for i in 0..MAX_PAID_VIEWS_PER_PAYER_OBJECT {
            let mut rid = [0xC0; 32];
            rid[0] = i as u8;
            r.record_paid_view(addr(7), key, rid, MIN_PAID_VIEW_FEE_ATOMS, 2)
                .unwrap();
        }
        assert_eq!(
            r.record_paid_view(addr(7), key, [0xEE; 32], MIN_PAID_VIEW_FEE_ATOMS, 2),
            Err(RegistryError::InvalidPaidView(
                "paid view receipt limit reached for payer on object"
            ))
        );
        // Once past retention, `record_paid_view` eagerly reaps stale receipts even
        // before `expire` runs.
        r.record_paid_view(
            addr(7),
            key,
            [0xEF; 32],
            MIN_PAID_VIEW_FEE_ATOMS,
            3 + BudParams::default().paid_view_retention_epochs(),
        )
        .unwrap();
        assert_eq!(r.paid_views.len(), 1);
    }

    /// Fills the paid view table to `rows` receipts for `objects` objects,
    /// paid at `epoch`.
    fn crowd_paid_views(r: &mut BudRegistry, rows: usize, objects: usize, epoch: u64) {
        for n in 0..rows {
            let mut id = [0x5A; 32];
            id[..8].copy_from_slice(&(n as u64).to_le_bytes());
            let mut object = [0x5B; 32];
            object[..8].copy_from_slice(&((n % objects) as u64).to_le_bytes());
            let rec = PaidViewRecord {
                payer: addr(9),
                object,
                amount_atoms: MIN_PAID_VIEW_FEE_ATOMS,
                paid_at_epoch: epoch,
                consumed: false,
            };
            r.paid_views.insert(id, rec);
        }
        r.local = LocalIndexes::rebuild(&r.objects, &r.paid_views);
    }

    #[test]
    fn a_crowded_view_table_asks_for_more_and_a_full_one_lets_the_ended_go() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"one more view");
        let key = up.record.commitment;
        let retention = BudParams::default().paid_view_retention_epochs();
        placed(&mut r, addr(1), up.record, 1, retention + 50).unwrap();

        crowd_paid_views(&mut r, MAX_PAID_VIEWS / 2, 64, 5);
        let refused = r.record_paid_view(addr(2), key, [0xD1; 32], MIN_PAID_VIEW_FEE_ATOMS, 5);
        assert!(refused.is_err(), "the plain minimum buys no place any more");
        let floor = r.paid_view_floor();
        assert!(floor > MIN_PAID_VIEW_FEE_ATOMS);
        r.record_paid_view(addr(2), key, [0xD1; 32], floor, 5)
            .unwrap();

        crowd_paid_views(&mut r, MAX_PAID_VIEWS, 64, 5);
        let price = r.paid_view_floor();
        assert!(r
            .record_paid_view(addr(2), key, [0xD2; 32], price, 5 + retention)
            .is_err());
        r.record_paid_view(addr(2), key, [0xD2; 32], price, 6 + retention)
            .unwrap();
        assert_eq!(r.paid_views.len(), 1);
    }

    /// The index the counts are read from forgets what the epoch sweep takes.
    #[test]
    fn the_view_index_holds_nothing_the_table_does_not() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"indexed views");
        let key = up.record.commitment;
        let retention = BudParams::default().paid_view_retention_epochs();
        placed(&mut r, addr(1), up.record, 1, 2 * retention + 50).unwrap();
        r.record_paid_view(addr(2), key, [0xD1; 32], MIN_PAID_VIEW_FEE_ATOMS, 5)
            .unwrap();
        assert_eq!(r.local.paid_views_by_object.len(), 1);
        r.expire(6 + retention);
        assert!(r.paid_views.is_empty());
        assert!(r.local.paid_views_by_object.is_empty());
    }

    #[test]
    fn verify_paid_view_at_enforces_expiry_and_minimum_fee() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"paid view at epoch check");
        let key = up.record.commitment;
        let lifetime = BudParams::default()
            .paid_view_retention_epochs()
            .saturating_add(50);
        placed(&mut r, addr(1), up.record, 1, lifetime).unwrap();

        let receipt_id = [0xD1; 32];
        r.record_paid_view(addr(2), key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 5)
            .unwrap();

        let zero_fee = PaidViewReceipt {
            payer: addr(2),
            object: key,
            receipt_id,
            fee_paid_atoms: 0,
        };
        assert!(!r.verify_paid_view(&zero_fee));

        let valid = PaidViewReceipt {
            payer: addr(2),
            object: key,
            receipt_id,
            fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS,
        };
        assert!(r.verify_paid_view_at(
            &valid,
            5 + BudParams::default().paid_view_retention_epochs()
        ));
        // Expired at `paid_at + retention + 1` even before `expire` runs.
        assert!(!r.verify_paid_view_at(
            &valid,
            6 + BudParams::default().paid_view_retention_epochs()
        ));
    }

    #[test]
    fn expire_evicts_and_revokes_grants_at_exact_expiry_epoch() {
        use super::super::grants::GrantBudError;

        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"grant exact expiry");
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 100).unwrap();
        let nft = [0x31; 32];
        r.bind_nft(nft, addr(1), Some(addr(1)), &key).unwrap();

        let nonce = [0x44; 32];
        let (row, capsule, _) = grant_for(&nft, &nonce, &key, 10, 1);
        let tag = row.grant_tag;
        r.issue_view_grant(&nft, &nonce, &addr(1), (row, &capsule), 1)
            .unwrap();
        assert_eq!(
            r.issue_view_grant(&nft, &nonce, &addr(1), (row, &capsule), 1),
            Err(RegistryError::Grant(GrantBudError::DuplicateOrRevokedTag))
        );

        r.expire(10);
        assert!(r.active_grant(&tag, 10).is_none());
        assert!(r.grant_row(&tag).is_none());
        // No record is kept for an expired grant: its own expiry refuses it.
        assert_eq!(
            r.issue_view_grant(&nft, &nonce, &addr(1), (row, &capsule), 10),
            Err(RegistryError::Grant(GrantBudError::ExpiredGrant))
        );
    }

    /// A sealed object of `addr(1)` with NFT `[0x33; 32]`, and its content
    /// key: the sale key a listing sells.
    fn sale_fixture() -> (BudRegistry, ObjectKey, NftId, [u8; 32]) {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = sealed(b"a sealed dataset for sale", 3);
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 100).unwrap();
        let nft = [0x33; 32];
        r.bind_nft(nft, addr(1), Some(addr(1)), &key).unwrap();
        let sale_key = super::super::keys::derive_object_content_key(&[3; 32], 1).0;
        (r, key, nft, sale_key)
    }

    fn list_online(
        r: &mut BudRegistry,
        (key, nft, sale_key): (ObjectKey, NftId, [u8; 32]),
        seller: &crate::crypto::hpke::HpkeKeyPair,
        (price, bond): (u64, u64),
    ) -> [u8; 32] {
        use crate::data_market::sale::sale_key_digest;
        let digest = sale_key_digest(&key, &sale_key);
        let listed = super::super::tx::apply(
            r,
            addr(1),
            super::super::tx::BudTx::ListForSale {
                nft,
                object: key,
                price_atoms: price,
                key_digest: digest,
                receive_key: seller.public_key().to_vec(),
                board_grant: None,
                bond_atoms: bond,
                preview: None,
            },
            1,
        )
        .unwrap();
        assert_eq!(
            listed,
            super::super::tx::Applied::SaleMoved(SaleFlow {
                deposit: bond,
                ..SaleFlow::default()
            })
        );
        r.sales().listing_of(&key).expect("the listing stands").0
    }

    /// A listing speaks for the seller that wrote it: its proceeds and its
    /// bond are that seller's, and only that seller delists it. The NFT of a
    /// listed object used to move all the same, and with it the object: the
    /// new holder could not delist, delete or burn its own object, while the
    /// old owner kept selling the key and collecting the price. The listed
    /// NFT now stays until its seller delists, as a delete or a burn does.
    #[test]
    fn a_listed_objects_nft_does_not_move_until_its_seller_delists() {
        use super::super::tx::{apply, BudTx};
        use crate::crypto::hpke::HpkeKeyPair;
        let (mut r, key, nft, sale_key) = sale_fixture();
        let seller = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let listing = list_online(&mut r, (key, nft, sale_key), &seller, (500, 500));

        assert_eq!(
            r.can_transfer_nft_reference(&nft, &addr(1), &addr(2)),
            Err(RegistryError::Sale(SaleError::AlreadyListed))
        );
        assert!(r.transfer_nft_reference(&nft, &addr(1), &addr(2)).is_err());
        assert_eq!(r.object(&key).unwrap().owner, addr(1), "nothing moved");

        apply(&mut r, addr(1), BudTx::Delist { listing }, 2).unwrap();
        r.transfer_nft_reference(&nft, &addr(1), &addr(2)).unwrap();
        assert_eq!(r.object(&key).unwrap().owner, addr(2));
    }

    /// Nobody signs for a sale worth less than its closing fee, nor for the
    /// listing of an object that ran out: the epoch step settles both, and
    /// every atom in escrow goes back to whom it belongs.
    #[test]
    fn the_epoch_step_settles_what_nobody_closes() {
        use super::super::tx::{apply, BudTx};
        use crate::core::account::AccountState;
        use crate::crypto::hpke::{encapsulate_seeded, HpkeKeyPair};
        use crate::data_market::sale::{escrow_account, sale_id, SALE_ANSWER_EPOCHS};
        let (mut r, key, nft, sale_key) = sale_fixture();
        let seller = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let listing = list_online(&mut r, (key, nft, sale_key), &seller, (5, 5));
        let (enc, _) = encapsulate_seeded(seller.public_key(), &[0x71; 32]).unwrap();
        let sale = sale_id(&listing, &addr(2), &enc, 0);
        let buy = BudTx::BuySale {
            listing,
            encapsulated: enc,
        };
        apply(&mut r, addr(2), buy, 2).unwrap();

        let account = crate::core::address::Address::from;
        let escrow = account(escrow_account());
        let mut state = AccountState::new();
        state.add_balance(&escrow, 10);
        state.bud = r.into();
        let held = |state: &AccountState| {
            [escrow, account(addr(1)), account(addr(2))].map(|who| state.get_balance(&who))
        };
        // The seller may still answer in the last epoch of its window.
        state.step_bud_epoch(2 + SALE_ANSWER_EPOCHS);
        assert!(state.bud.sales().sale(&sale).is_some());
        assert_eq!(held(&state), [10, 0, 0]);
        // It did not: the buyer is refunded and the listing goes on.
        state.step_bud_epoch(3 + SALE_ANSWER_EPOCHS);
        assert!(state.bud.sales().sale(&sale).is_none());
        assert!(state.bud.object(&key).is_some());
        assert!(state.bud.sales().listing(&listing).is_some());
        assert_eq!(held(&state), [5, 0, 5]);
        // The object runs out, and with it what there was to sell.
        let end = state.bud.object(&key).unwrap().expires_at + 1;
        state.step_bud_epoch(end);
        assert!(state.bud.object(&key).is_none());
        state.step_bud_epoch(end + 1);
        assert!(state.bud.sales().listing(&listing).is_none());
        assert_eq!(held(&state), [0, 5, 5]);
    }

    #[test]
    fn an_optimistic_sale_settles_and_its_object_stays_until_the_lock_ends() {
        use super::super::tx::{apply, Applied, BudTx};
        use crate::crypto::hpke::{encapsulate_seeded, HpkeKeyPair};
        use crate::data_market::sale::{
            apply_mask, sale_id, sale_key_digest, sale_mask, SALE_ANSWER_EPOCHS,
            SALE_DISPUTE_EPOCHS, SALE_LOCK_EPOCHS,
        };
        let (mut r, key, nft, sale_key) = sale_fixture();
        let seller = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let listing = list_online(&mut r, (key, nft, sale_key), &seller, (500, 500));
        // Listed content stays: the seller cannot pull it from under a buyer.
        assert!(matches!(
            r.delete_object(&key, &addr(1), 2),
            Err(RegistryError::SaleLocked(_))
        ));

        let seed = [0x71; 32];
        let (enc, secret) = encapsulate_seeded(seller.public_key(), &seed).unwrap();
        let bought = apply(
            &mut r,
            addr(2),
            BudTx::BuySale {
                listing,
                encapsulated: enc.clone(),
            },
            2,
        )
        .unwrap();
        assert!(matches!(bought, Applied::SaleMoved(f) if f.deposit == 500));
        let sale = sale_id(&listing, &addr(2), &enc, 0);

        // The seller decapsulates and answers with the masked key.
        let theirs = seller.decapsulate(&enc).unwrap();
        let masked = apply_mask(&sale_key, &sale_mask(&sale, &theirs));
        apply(
            &mut r,
            addr(1),
            BudTx::AnswerSale {
                sale,
                masked_key: masked,
            },
            3,
        )
        .unwrap();
        // The buyer unmasks it, checks it and opens the content with it.
        let key_out = apply_mask(&masked, &sale_mask(&sale, &secret));
        assert_eq!(
            sale_key_digest(&key, &key_out),
            r.sales().listing(&listing).unwrap().key_digest
        );
        let object = super::super::seal::seal_object(
            b"a sealed dataset for sale",
            &super::super::content_id::ContentKey(sale_key),
            [3; 32],
        )
        .unwrap();
        let opened = super::super::seal::open_sealed_object(
            &object,
            &super::super::content_id::ContentKey(key_out),
            &mut super::super::meter::Meter::for_object(1 << 20),
        )
        .unwrap();
        assert_eq!(opened, b"a sealed dataset for sale");
        // The buyer reseals it under their own key: their own object.
        let mine = super::super::pipeline::prepare_sealed_upload(
            &opened,
            &super::super::keys::derive_object_content_key(&[9; 32], 1),
            [9; 32],
            &P,
            &BudLimits::default(),
            space(),
        )
        .unwrap();
        assert!(placed(&mut r, addr(2), mine.record, 3, 100).is_ok());

        // Too early to settle; after the dispute window the seller is paid.
        assert_eq!(
            apply(&mut r, addr(7), BudTx::CloseSale { sale }, 4),
            Err(RegistryError::Sale(SaleError::WindowOpen))
        );
        let paid = apply(
            &mut r,
            addr(7),
            BudTx::CloseSale { sale },
            4 + SALE_DISPUTE_EPOCHS,
        )
        .unwrap();
        let expected = SaleFlow {
            deposit: 0,
            payouts: [(addr(1), 500), ([0u8; 32], 0)],
        };
        assert_eq!(paid, Applied::SaleMoved(expected));

        // Delisting returns the bond; the sale lock still holds the object.
        apply(&mut r, addr(1), BudTx::Delist { listing }, 5).unwrap();
        let until = 2 + SALE_ANSWER_EPOCHS + SALE_DISPUTE_EPOCHS + SALE_LOCK_EPOCHS;
        assert_eq!(r.sales().sale_lock_until(&key), Some(until));
        assert_eq!(
            r.burn_reference(&nft, &addr(1), until - 1),
            Err(RegistryError::SaleLocked(until))
        );
        assert!(r.delete_object(&key, &addr(1), until).is_ok());
    }

    #[test]
    fn a_seller_who_posts_a_wrong_key_is_slashed_and_the_buyer_refunded() {
        use super::super::tx::{apply, Applied, BudTx};
        use crate::crypto::hpke::{encapsulate_seeded, HpkeKeyPair};
        use crate::data_market::sale::{apply_mask, sale_id, sale_mask};
        let (mut r, key, nft, sale_key) = sale_fixture();
        let seller = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let listing = list_online(&mut r, (key, nft, sale_key), &seller, (500, 1_000));
        let seed = [0x71; 32];
        let (enc, _) = encapsulate_seeded(seller.public_key(), &seed).unwrap();
        apply(
            &mut r,
            addr(2),
            BudTx::BuySale {
                listing,
                encapsulated: enc.clone(),
            },
            2,
        )
        .unwrap();
        let sale = sale_id(&listing, &addr(2), &enc, 0);
        let theirs = seller.decapsulate(&enc).unwrap();
        let wrong = apply_mask(&[0xee; 32], &sale_mask(&sale, &theirs));
        apply(
            &mut r,
            addr(1),
            BudTx::AnswerSale {
                sale,
                masked_key: wrong,
            },
            3,
        )
        .unwrap();
        // Only the buyer disputes, and only with the seed of the sale.
        assert_eq!(
            apply(
                &mut r,
                addr(2),
                BudTx::DisputeSale {
                    sale,
                    seed: [0x72; 32]
                },
                4
            ),
            Err(RegistryError::Sale(SaleError::SeedMismatch))
        );
        assert_eq!(
            apply(&mut r, addr(3), BudTx::DisputeSale { sale, seed }, 4),
            Err(RegistryError::Sale(SaleError::NotParty))
        );
        let refund = apply(&mut r, addr(2), BudTx::DisputeSale { sale, seed }, 4).unwrap();
        let expected = SaleFlow {
            deposit: 0,
            payouts: [(addr(2), 1_000), ([0u8; 32], 0)],
        };
        assert_eq!(refund, Applied::SaleMoved(expected));
        assert!(r.sales().sale(&sale).is_none());
        assert_eq!(r.sales().listing(&listing).unwrap().bond_atoms, 500);
    }

    #[test]
    fn a_board_sale_opens_only_for_its_buyer_and_pays_on_release() {
        use super::super::content_id::ContentKey;
        use super::super::grants::{build_grant, compute_grant_tag, GrantTerms};
        use super::super::key_release::{open_released, release_share, seal_board_capsule};
        use super::super::tx::{apply, Applied, BudTx};
        use crate::data_market::sale::{sale_id, sale_key_digest};

        let (mut r, key, nft, sale_key) = sale_fixture();
        let pairs = seat_board(&mut r);
        let nonce = [0x45; 32];
        let tag = compute_grant_tag(&nft, &nonce);
        let members = r.board_selection(&tag).unwrap();
        let with_keys: Vec<(Address, Vec<u8>)> = members
            .iter()
            .map(|m| (*m, r.board_key(m).unwrap().kem_public.clone()))
            .collect();
        let mut n = 3u8;
        let mut fill = |buf: &mut [u8]| {
            for b in buf {
                n = n.wrapping_mul(37).wrapping_add(5);
                *b = n;
            }
        };
        let content_key = ContentKey(sale_key);
        let capsule =
            seal_board_capsule(&with_keys, &tag, (&key, &content_key), None, &mut fill).unwrap();
        let terms = GrantTerms {
            revoke_secret: &[0x46; 32],
            capsule: &capsule,
            policy: GrantPolicy::BOARD
                .with(GrantPolicy::SALE)
                .with(GrantPolicy::ONCE),
            expires_at_epoch: 50,
            opens_at_epoch: 0,
        };
        let (row, bytes) = build_grant(&nft, &nonce, &terms, 1).unwrap();
        r.issue_view_grant(&nft, &nonce, &addr(1), (row, &bytes), 1)
            .unwrap();
        // A sold capsule is not open to a request without a purchase.
        let ephemeral = crate::crypto::hpke::HpkeKeyPair::from_seed(&[0x5E; 32]).unwrap();
        assert_eq!(
            r.consume_grant(addr(2), &tag, ephemeral.public_key().to_vec(), (100, 40, 2)),
            Err(RegistryError::Sale(SaleError::NotParty))
        );

        let digest = sale_key_digest(&key, &sale_key);
        let list = BudTx::ListForSale {
            nft,
            object: key,
            price_atoms: 700,
            key_digest: digest,
            receive_key: Vec::new(),
            board_grant: Some((tag, nonce)),
            bond_atoms: 0,
            preview: None,
        };
        apply(&mut r, addr(1), list, 2).unwrap();
        let (listing, _) = r.sales().listing_of(&key).expect("the listing stands");
        apply(
            &mut r,
            addr(2),
            BudTx::BuySale {
                listing,
                encapsulated: Vec::new(),
            },
            2,
        )
        .unwrap();
        let sale = sale_id(&listing, &addr(2), &[], 0);
        // Another account still cannot consume it; the buyer can.
        assert_eq!(
            r.consume_grant(addr(8), &tag, ephemeral.public_key().to_vec(), (100, 40, 2)),
            Err(RegistryError::Sale(SaleError::NotParty))
        );
        r.consume_grant(addr(2), &tag, ephemeral.public_key().to_vec(), (100, 40, 2))
            .unwrap();
        let consumption = r.consumption(&tag).unwrap().clone();
        let released: Vec<(Address, Vec<u8>)> = members
            .iter()
            .take(usize::from(BOARD_THRESHOLD))
            .map(|m| {
                (
                    *m,
                    release_share(&capsule, (m, &pairs[m]), &tag, &consumption, 40).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            open_released(&capsule, &ephemeral, &tag, &released, None).unwrap(),
            (key, content_key)
        );
        // Until a threshold reports, the seller waits.
        assert_eq!(
            apply(&mut r, addr(1), BudTx::CloseSale { sale }, 3),
            Err(RegistryError::Sale(SaleError::WindowOpen))
        );
        for m in members.iter().take(usize::from(BOARD_THRESHOLD)) {
            r.report_release(m, &tag, 3).unwrap();
        }
        let paid = apply(&mut r, addr(1), BudTx::CloseSale { sale }, 3).unwrap();
        let expected = SaleFlow {
            deposit: 0,
            payouts: [(addr(1), 700), ([0u8; 32], 0)],
        };
        assert_eq!(paid, Applied::SaleMoved(expected));
        assert!(r.sales().listing(&listing).is_none());
    }

    /// Seat four lane A and four lane B board keys; returns their key pairs.
    fn seat_board(r: &mut BudRegistry) -> BTreeMap<Address, crate::crypto::hpke::HpkeKeyPair> {
        use crate::consensus::ldf::sig::Lane;
        let mut pairs = BTreeMap::new();
        for i in 1..=8u8 {
            let pair = crate::crypto::hpke::HpkeKeyPair::from_seed(&[0x80 + i; 32]).unwrap();
            let lane = if i <= 4 { Lane::A } else { Lane::B };
            r.register_board_key(addr(0x80 + i), Some(lane), pair.public_key().to_vec())
                .unwrap();
            pairs.insert(addr(0x80 + i), pair);
        }
        pairs
    }

    #[test]
    fn an_inheritance_opens_only_after_the_silence() {
        use super::super::content_id::ContentKey;
        use super::super::grants::{build_grant, compute_grant_tag, GrantBudError, GrantTerms};
        use super::super::key_release::{
            may_release, open_released, reseal_share, seal_board_capsule,
        };

        let mut r = BudRegistry::with_full_custodians(4);
        let mut params = BudParams::NEW_CHAIN;
        // The upload below is coded for the first placement rule.
        params.activation.custody_rule_2 = None;
        r.set_params(params);
        let up = upload(b"what the heirs read");
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 100).unwrap();
        let nft = [0x32; 32];
        r.bind_nft(nft, addr(1), Some(addr(1)), &key).unwrap();
        let pairs = seat_board(&mut r);
        let mut n = 1u8;
        let mut fill = |buf: &mut [u8]| {
            for b in buf {
                n = n.wrapping_mul(37).wrapping_add(5);
                *b = n;
            }
        };
        let will = ContentKey([0x77; 32]);
        let policy = GrantPolicy::BOARD.with(GrantPolicy::TIMELOCK);
        let mut write = |r: &mut BudRegistry, nonce: [u8; 32], (epoch, opens): (u64, u32)| {
            let tag = compute_grant_tag(&nft, &nonce);
            let members: Vec<(Address, Vec<u8>)> = r
                .board_selection(&tag)
                .unwrap()
                .into_iter()
                .map(|m| (m, r.board_key(&m).unwrap().kem_public.clone()))
                .collect();
            let capsule =
                seal_board_capsule(&members, &tag, (&key, &will), None, &mut fill).unwrap();
            let terms = GrantTerms {
                revoke_secret: &[0x46; 32],
                capsule: &capsule,
                policy,
                expires_at_epoch: 90,
                opens_at_epoch: opens,
            };
            let (row, bytes) = build_grant(&nft, &nonce, &terms, epoch).unwrap();
            r.issue_view_grant(&nft, &nonce, &addr(1), (row, &bytes), epoch)
                .unwrap();
            (tag, capsule)
        };
        // Each month the device writes a new one and takes the old one back.
        let (old, _) = write(&mut r, [1; 32], (1, 20));
        let (tag, capsule) = write(&mut r, [2; 32], (11, 30));
        r.revoke_view_grant(&old, &[0x46; 32]).unwrap();
        let heir = crate::crypto::hpke::HpkeKeyPair::from_seed(&[0x5E; 32]).unwrap();
        let asked = |r: &BudRegistry, tag: &[u8; 32], epoch: u64| {
            may_release(r, tag, Some(heir.public_key()), (epoch, 0))
        };
        assert!(asked(&r, &old, 25).is_err(), "the device was heard since");
        assert!(asked(&r, &tag, 29).is_err());
        assert_eq!(
            r.consume_grant(addr(9), &tag, heir.public_key().to_vec(), (0, 1, 29)),
            Err(RegistryError::Grant(GrantBudError::NotOpenYet))
        );
        // The device is silent: at epoch 30 the board opens it to the heirs.
        let (_, to) = asked(&r, &tag, 30).unwrap();
        let released: Vec<(Address, Vec<u8>)> = r
            .board_selection(&tag)
            .unwrap()
            .into_iter()
            .take(5)
            .map(|m| {
                (
                    m,
                    reseal_share(&capsule, (&m, &pairs[&m]), &tag, &to).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            open_released(&capsule, &heir, &tag, &released, None).unwrap(),
            (key, will.clone())
        );
        assert!(asked(&r, &tag, 90).is_err(), "it has ended");
    }

    #[test]
    fn a_once_grant_is_released_by_the_board_once_and_pays_who_answered() {
        use super::super::content_id::ContentKey;
        use super::super::grants::{build_grant, compute_grant_tag, GrantBudError, GrantTerms};
        use super::super::key_release::{
            open_released, release_share, seal_board_capsule, BOARD_THRESHOLD,
        };

        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"one look only");
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 100).unwrap();
        let nft = [0x32; 32];
        r.bind_nft(nft, addr(1), Some(addr(1)), &key).unwrap();
        // A member outside both lanes is refused; a bad key too.
        assert_eq!(
            r.register_board_key(addr(0x70), None, vec![0; 1216]),
            Err(RegistryError::NotAuthorized)
        );
        assert!(r
            .register_board_key(
                addr(0x70),
                Some(crate::consensus::ldf::sig::Lane::A),
                vec![0; 3]
            )
            .is_err());
        let pairs = seat_board(&mut r);

        let nonce = [0x45; 32];
        let tag = compute_grant_tag(&nft, &nonce);
        let members = r.board_selection(&tag).unwrap();
        let with_keys: Vec<(Address, Vec<u8>)> = members
            .iter()
            .map(|m| (*m, r.board_key(m).unwrap().kem_public.clone()))
            .collect();
        let content_key = ContentKey([0x99; 32]);
        // Whoever holds the link reads; the chain never sees this secret.
        let link = [0x4C; 32];
        let mut n = 1u8;
        let mut fill = |buf: &mut [u8]| {
            for b in buf {
                n = n.wrapping_mul(37).wrapping_add(5);
                *b = n;
            }
        };
        let capsule = seal_board_capsule(
            &with_keys,
            &tag,
            (&key, &content_key),
            Some(&link),
            &mut fill,
        )
        .unwrap();
        let secret = [0x46; 32];
        let policy = GrantPolicy::ONCE.with(GrantPolicy::BOARD);
        let terms = GrantTerms {
            revoke_secret: &secret,
            capsule: &capsule,
            policy,
            expires_at_epoch: 50,
            opens_at_epoch: 0,
        };
        let (row, bytes) = build_grant(&nft, &nonce, &terms, 1).unwrap();

        // A capsule for other members is refused at the door.
        let mut wrong = with_keys.clone();
        wrong[0].0 = addr(0x7F);
        wrong.sort_by_key(|member| member.0);
        let stray =
            seal_board_capsule(&wrong, &tag, (&key, &content_key), Some(&link), &mut fill).unwrap();
        let stray_terms = GrantTerms {
            capsule: &stray,
            ..terms
        };
        let (stray_row, stray_bytes) = build_grant(&nft, &nonce, &stray_terms, 1).unwrap();
        assert_eq!(
            r.issue_view_grant(&nft, &nonce, &addr(1), (stray_row, &stray_bytes), 1),
            Err(RegistryError::Grant(GrantBudError::InvalidCapsule))
        );
        r.issue_view_grant(&nft, &nonce, &addr(1), (row, &bytes), 1)
            .unwrap();

        // First request consumes; a second is refused.
        let ephemeral = crate::crypto::hpke::HpkeKeyPair::from_seed(&[0x5E; 32]).unwrap();
        r.consume_grant(
            addr(9),
            &tag,
            ephemeral.public_key().to_vec(),
            (1000, 40, 2),
        )
        .unwrap();
        assert_eq!(
            r.consume_grant(
                addr(8),
                &tag,
                ephemeral.public_key().to_vec(),
                (1000, 41, 2)
            ),
            Err(RegistryError::Grant(GrantBudError::DuplicateOrRevokedTag))
        );

        // Members release once the request is final; five rebuild the key.
        let consumption = r.consumption(&tag).unwrap().clone();
        assert!(release_share(
            &capsule,
            (&members[0], &pairs[&members[0]]),
            &tag,
            &consumption,
            39
        )
        .is_err());
        let released: Vec<(Address, Vec<u8>)> = members
            .iter()
            .take(usize::from(BOARD_THRESHOLD))
            .map(|m| {
                (
                    *m,
                    release_share(&capsule, (m, &pairs[m]), &tag, &consumption, 40).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            open_released(&capsule, &ephemeral, &tag, &released, Some(&link)).unwrap(),
            (key, content_key)
        );
        // A stranger who read the tag in the chain and asked first holds the
        // same shares and still opens nothing.
        for guess in [None, Some(&[0; 32])] {
            assert!(open_released(&capsule, &ephemeral, &tag, &released, guess).is_err());
        }

        // Reports pay the answering members; a stranger is refused, and so
        // is the payer while the grant lives.
        let mut paid = 0;
        for m in members.iter().take(usize::from(BOARD_THRESHOLD) - 1) {
            paid += r.report_release(m, &tag, 2).unwrap();
        }
        assert_eq!(
            r.report_release(&members[0], &tag, 2),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(
            r.report_release(&addr(0x7F), &tag, 2),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(
            r.report_release(&addr(9), &tag, 2),
            Err(RegistryError::NotAuthorized)
        );
        // After the grant ends the payer takes back what no member earned.
        r.expire(50);
        let refund = r.report_release(&addr(9), &tag, 50).unwrap();
        assert_eq!(paid + refund, 1000);
        assert!(r.consumption(&tag).is_none());
    }

    #[test]
    fn bind_nft_refuses_pending_replacement_and_release_replaced_preserves_refs() {
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        let old_up = upload(b"replace reference migration");
        let old_key = old_up.record.commitment;
        placed(&mut r, addr(1), old_up.record.clone(), 0, 50).unwrap();
        r.ack_all(&old_key);
        let existing_nft = [0x61; 32];
        r.bind_nft(existing_nft, addr(1), Some(addr(1)), &old_key)
            .unwrap();

        let mut new_record = old_up.record;
        new_record.codec = if new_record.codec == 0 { 1 } else { 0 };
        new_record.object_len = new_record.object_len.saturating_add(1);
        new_record.commitment = [0xFE; 32];
        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let attestations: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &old_key, &new_record).unwrap())
            .collect();
        let new_key = r
            .replace_object(
                (addr(10), 10_000),
                &old_key,
                new_record,
                &attestations,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();

        let late_nft = [0x62; 32];
        assert!(matches!(
            r.bind_nft(late_nft, addr(2), Some(addr(2)), &old_key),
            Err(RegistryError::BadRecord(_))
        ));
        r.bind_nft(late_nft, addr(2), Some(addr(2)), &new_key)
            .unwrap();

        r.ack_all(&new_key);
        assert_eq!(r.nft_binding(&existing_nft), Some((new_key, addr(1))));
        assert_eq!(r.nft_binding(&late_nft), Some((new_key, addr(2))));

        let nft_view = r.query_json(&BudQuery::Nft(existing_nft));
        assert_eq!(nft_view["status"], "live");
        assert_eq!(nft_view["commitment"], hex::encode(new_key));
        assert_eq!(nft_view["nft_id"], hex::encode(existing_nft));
        assert_eq!(nft_view["nft_owner"], hex::encode(addr(1)));
        assert!(r.query_json(&BudQuery::Nft([0xFE; 32])).is_null());

        let placement_view = r.query_json(&BudQuery::Placement(new_key));
        assert_eq!(placement_view["status"], "live");
        // Four full holders under the rule: each holds part of every
        // segment, and the replacement is placed under the same directory.
        assert_eq!(placement_view["n_full"], 4);
        assert_eq!(placement_view["n_mobile"], 0);
        let holders = placement_view["holders"]
            .as_array()
            .expect("a live placement lists its holders");
        assert_eq!(holders.len(), 4);
        assert!(holders.iter().all(|h| h["class"] == "Full"));
        assert_eq!(
            r.query_json(&BudQuery::Placement(old_key))["status"],
            "replaced"
        );
    }

    #[test]
    fn query_json_grant_at_distinguishes_active_expired_and_revoked_grants() {
        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(1);
        let up = upload(b"sealed grant status payload");
        let obj = up.record.commitment;
        placed(&mut r, owner, up.record, 0, 20).unwrap();
        let nft = [0x91u8; 32];
        r.bind_nft(nft, owner, Some(owner), &obj).unwrap();

        let nonce = [0x55u8; 32];
        let (row, capsule, secret) = grant_for(&nft, &nonce, &obj, 15, 0);
        let tag = row.grant_tag;
        r.issue_view_grant(&nft, &nonce, &owner, (row, &capsule), 0)
            .unwrap();

        let active = r.query_json(&BudQuery::GrantAt(tag, 14));
        assert_eq!(active["status"], "active");
        assert_eq!(active["current_epoch"], 14);
        // The answer carries the row itself, the bytes a reader checks
        // the capsule against.
        let served = hex::decode(active["row"].as_str().unwrap()).unwrap();
        assert_eq!(served.len(), super::super::grants::GRANT_ROW_BYTES);
        assert_eq!(
            super::super::grants::GrantRow::from_bytes(&served).unwrap(),
            row
        );

        let expired = r.query_json(&BudQuery::GrantAt(tag, 15));
        assert_eq!(expired["status"], "expired");
        assert_eq!(expired["expires_at_epoch"], 15);

        assert_eq!(
            r.revoke_view_grant(&tag, &[0u8; 32]),
            Err(RegistryError::Grant(
                super::super::grants::GrantBudError::WrongRevokeSecret
            ))
        );
        r.revoke_view_grant(&tag, &secret).unwrap();
        let revoked = r.query_json(&BudQuery::GrantAt(tag, 16));
        assert_eq!(revoked["status"], "revoked");
        assert!(r.query_json(&BudQuery::GrantAt([0xAA; 32], 16)).is_null());
    }

    #[test]
    fn dropping_expired_or_burned_dependent_clears_base_deps_and_unblocks_base_burn() {
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(1);
        let base_up = upload(b"base object for dep cleanup test");
        let base_key = base_up.record.commitment;
        placed(&mut r, owner, base_up.record, 0, 50).unwrap();
        r.ack_all(&base_key);
        let base_nft = [0xD1; 32];
        r.bind_nft(base_nft, owner, Some(owner), &base_key).unwrap();

        let dep_exp_up = upload(b"expiring dependent delta object");
        let dep_exp_key = dep_exp_up.record.commitment;
        placed(&mut r, owner, dep_exp_up.record, 0, 5).unwrap();
        r.register_dependency(dep_exp_key, base_key).unwrap();
        assert_eq!(r.refcount(&base_key), 2);
        assert_eq!(r.dependents(&base_key), 1);

        // Expiring the dependent removes it from `base_deps[base_key]` too.
        r.expire(6);
        assert!(r.object(&dep_exp_key).is_none());
        assert_eq!(r.refcount(&base_key), 1);
        assert_eq!(r.dependents(&base_key), 0);

        // Burning a second dependent also clears `base_deps[base_key]` and unblocks `base_nft` burn.
        let dep_burn_up = upload(b"burnable dependent delta object");
        let dep_burn_key = dep_burn_up.record.commitment;
        placed(&mut r, owner, dep_burn_up.record, 6, 40).unwrap();
        let dep_nft = [0xD2; 32];
        r.bind_nft(dep_nft, owner, Some(owner), &dep_burn_key)
            .unwrap();
        r.register_dependency(dep_burn_key, base_key).unwrap();
        assert_eq!(r.refcount(&base_key), 2);
        assert!(r.burn_reference(&dep_nft, &owner, 7).unwrap());
        assert_eq!(r.refcount(&base_key), 1);
        assert!(r.burn_reference(&base_nft, &owner, 7).unwrap());
        assert!(r.is_tombstoned(&base_key));

        // Chained finalized replacements (`k1 -> k2 -> k3`) leave zero orphan redirects on delete.
        let k1_up = upload(b"chained replacement deletion test");
        let k1 = k1_up.record.commitment;
        placed(&mut r, owner, k1_up.record.clone(), 10, 50).unwrap();
        r.ack_all(&k1);
        let chain_nft = [0xD3; 32];
        r.bind_nft(chain_nft, owner, Some(owner), &k1).unwrap();
        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let mut r2 = k1_up.record;
        r2.codec = if r2.codec == 0 { 1 } else { 0 };
        r2.object_len = r2.object_len.saturating_add(1);
        r2.commitment = [0xC2; 32];
        let att2: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &k1, &r2).unwrap())
            .collect();
        let k2 = r
            .replace_object(
                (addr(10), 10_000),
                &k1,
                r2.clone(),
                &att2,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    11,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();
        r.ack_all(&k2);
        assert_eq!(r.resolve_live_object(&k1).map(|(k, _)| k), Some(k2));

        let mut r3 = r2;
        r3.codec = if r3.codec == 0 { 1 } else { 0 };
        r3.object_len = r3.object_len.saturating_add(1);
        r3.commitment = [0xC3; 32];
        let att3: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &k2, &r3).unwrap())
            .collect();
        let k3 = r
            .replace_object(
                (addr(10), 10_000),
                &k2,
                r3,
                &att3,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    12,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();
        r.ack_all(&k3);
        assert_eq!(r.resolve_live_object(&k1).map(|(k, _)| k), Some(k3));
        assert!(r.burn_reference(&chain_nft, &owner, 13).unwrap());
        assert!(r.resolve_live_object(&k1).is_none());
        assert!(r.replacement(&k1).is_none());
        assert!(r.replacement(&k2).is_none());
    }

    #[test]
    fn pending_replacement_enforces_base_dependencies_across_burn_transfer_and_detach() {
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        under_rebase(&mut r);
        let owner = addr(1);
        let outsider = addr(99);
        let base_up = sealed(b"pending replacement base dependency object", 0x31);
        let base_old = base_up.record.commitment;
        placed(&mut r, owner, base_up.record.clone(), 0, 50).unwrap();
        let base_nft = [0xD1; 32];
        r.bind_nft(base_nft, owner, Some(owner), &base_old).unwrap();
        r.ack_all(&base_old);

        let dep_up = sealed(b"dependent child object referencing base", 0x32);
        let dep_key = dep_up.record.commitment;
        placed(&mut r, owner, dep_up.record, 0, 50).unwrap();
        r.register_dependency(dep_key, base_old).unwrap();

        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12, 13]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let mut base_new_rec = base_up.record;
        base_new_rec.codec = if base_new_rec.codec == 0 { 1 } else { 0 };
        base_new_rec.object_len = base_new_rec.object_len.saturating_add(2);
        base_new_rec.commitment = [0xD2; 32];
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &base_old, &base_new_rec).unwrap())
            .collect();
        // A sealed object's replacement is its owner's to propose.
        let base_new = r
            .replace_object(
                (owner, 10_000),
                &base_old,
                base_new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();

        // While replacement is pending, `base_nft` already points at `base_new`
        // while `base_deps` still keys off `base_old`: a sealed base keeps its
        // dependent's owner, and its last burn retires it instead of deleting.
        assert_eq!(
            r.can_release_verified_nft_reference(&base_nft, &owner),
            Ok(true)
        );
        assert_eq!(
            r.can_transfer_nft_reference(&base_nft, &owner, &outsider),
            Err(RegistryError::CrossOwnerDependency)
        );
        assert_eq!(r.burn_reference(&base_nft, &owner, 2), Ok(false));
        assert!(r.is_retiring(&base_new));
        assert!(r.is_burning(&base_nft));
        assert_eq!(
            r.burn_reference(&base_nft, &owner, 2),
            Err(RegistryError::Retire("the NFT is already burning"))
        );
        assert_eq!(
            r.can_transfer_nft_reference(&base_nft, &owner, &outsider),
            Err(RegistryError::Retire("a burning NFT does not move"))
        );
        assert_eq!(
            r.complete_retire(&base_new, &[], 3),
            Err(RegistryError::Retire("dependents still stand on the base"))
        );
        r.detach_dependency(&dep_key, &base_old, 2);
        assert!(
            r.object(&base_old).is_some(),
            "pending predecessor must remain intact until new custody confirms"
        );
        assert!(r.resolve_live_object(&base_new).is_some());

        r.ack_all(&base_new);
        assert_eq!(
            r.complete_retire(&base_new, &[], 3),
            Ok(Some((base_nft, owner)))
        );
        assert!(r.object(&base_new).is_none());
        assert!(!r.is_burning(&base_nft));
        assert!(!r.is_retiring(&base_new));
    }

    #[test]
    fn pending_replacement_dependent_blocks_cross_owner_transfer() {
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(2);
        let outsider = addr(88);
        let base_up = sealed(b"immutable base object owned by alice", 0x33);
        let base_key = base_up.record.commitment;
        placed(&mut r, owner, base_up.record, 0, 50).unwrap();
        r.ack_all(&base_key);

        let dep_up = sealed(b"dependent object slated for replacement", 0x34);
        let dep_old = dep_up.record.commitment;
        placed(&mut r, owner, dep_up.record.clone(), 0, 50).unwrap();
        let dep_nft = [0xD3; 32];
        r.bind_nft(dep_nft, owner, Some(owner), &dep_old).unwrap();
        r.ack_all(&dep_old);
        r.register_dependency(dep_old, base_key).unwrap();

        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12, 13]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let mut dep_new_rec = dep_up.record;
        dep_new_rec.codec = if dep_new_rec.codec == 0 { 1 } else { 0 };
        dep_new_rec.object_len = dep_new_rec.object_len.saturating_add(3);
        dep_new_rec.commitment = [0xD4; 32];
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &dep_old, &dep_new_rec).unwrap())
            .collect();
        // A sealed object's replacement is its owner's to propose.
        let _dep_new = r
            .replace_object(
                (owner, 10_000),
                &dep_old,
                dep_new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();

        assert_eq!(
            r.can_transfer_nft_reference(&dep_nft, &owner, &outsider),
            Err(RegistryError::CrossOwnerDependency)
        );
    }

    #[test]
    fn finalized_replacement_rejects_reregistration_under_superseded_commitment() {
        use super::super::keys::derive_object_content_key;
        use super::super::pipeline::prepare_sealed_upload;
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(3);
        let ck = derive_object_content_key(&[0x55; 32], 1);
        let up = prepare_sealed_upload(
            b"sealed object replaced and finalized",
            &ck,
            [0x19; 32],
            &P,
            &BudLimits::default(),
            space(),
        )
        .unwrap();
        let old_key = up.record.commitment;
        placed(&mut r, owner, up.record.clone(), 0, 50).unwrap();
        r.ack_all(&old_key);

        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12, 13]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let mut new_rec = up.record.clone();
        new_rec.codec = if new_rec.codec == 0 { 1 } else { 0 };
        new_rec.object_len = new_rec.object_len.saturating_add(4);
        new_rec.commitment = [0xD5; 32];
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &old_key, &new_rec).unwrap())
            .collect();
        let new_key = r
            .replace_object(
                (owner, 10_000),
                &old_key,
                new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();
        r.ack_all(&new_key);
        assert!(r.object(&old_key).is_none());
        assert_eq!(
            r.resolve_live_object(&old_key).map(|(k, _)| k),
            Some(new_key)
        );

        assert_eq!(
            placed(&mut r, addr(77), up.record, 2, 50),
            Err(RegistryError::BadRecord("commitment was already replaced"))
        );
        assert_eq!(
            r.resolve_live_object(&old_key).map(|(k, _)| k),
            Some(new_key)
        );
    }

    #[test]
    fn a_takedown_cleans_unfinalized_replacement_and_blocks_ack_resurrection() {
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(1);
        let up = upload(b"dao takedown across pending replacement");
        let old_key = up.record.commitment;
        let digest = up.record.content_id.digest;
        placed(&mut r, owner, up.record.clone(), 0, 50).unwrap();
        let nft = [0xE1; 32];
        r.bind_nft(nft, owner, Some(owner), &old_key).unwrap();
        r.ack_all(&old_key);
        assert_eq!(r.public_object(&digest), Some(old_key));

        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12, 13]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let mut new_rec = up.record;
        new_rec.codec = if new_rec.codec == 0 { 1 } else { 0 };
        new_rec.object_len = new_rec.object_len.saturating_add(5);
        new_rec.commitment = [0xE2; 32];
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &old_key, &new_rec).unwrap())
            .collect();
        let new_key = r
            .replace_object(
                (addr(10), 10_000),
                &old_key,
                new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();
        assert!(r.replacement(&old_key).is_some_and(|rep| !rep.finalized));

        let (deleted, retiring) = r.takedown(&digest, 2);
        assert!(deleted.contains(&old_key));
        assert!(retiring.is_empty());
        assert!(r.object(&old_key).is_none());
        assert!(r.object(&new_key).is_none());
        assert!(r.replacement(&old_key).is_none());
        assert!(r.nft_binding(&nft).is_none());
        assert!(r.public_object(&digest).is_none());
        assert!(r.resolve_live_object(&old_key).is_none());
        assert!(r.is_tombstoned(&old_key));
        assert_eq!(
            r.ack(&new_key, &addr(10)),
            Err(RegistryError::UnknownObject)
        );
        assert!(r.public_object(&digest).is_none());
    }

    #[test]
    fn delete_object_retires_a_pending_replacement_with_base_dependents() {
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        under_rebase(&mut r);
        let owner = addr(4);
        let base_up = upload(b"delete_object pending replacement dep guard");
        let base_old = base_up.record.commitment;
        placed(&mut r, owner, base_up.record.clone(), 0, 50).unwrap();
        r.ack_all(&base_old);

        let dep_up = upload(b"dependent child blocking delete_object");
        let dep_key = dep_up.record.commitment;
        placed(&mut r, owner, dep_up.record, 0, 50).unwrap();
        r.register_dependency(dep_key, base_old).unwrap();

        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12, 13]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let mut new_rec = base_up.record;
        new_rec.codec = if new_rec.codec == 0 { 1 } else { 0 };
        new_rec.object_len = new_rec.object_len.saturating_add(4);
        new_rec.commitment = [0xE6; 32];
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &base_old, &new_rec).unwrap())
            .collect();
        let base_new = r
            .replace_object(
                (addr(10), 10_000),
                &base_old,
                new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();

        // A base others stand on retires rather than going, once.
        r.delete_object(&base_new, &owner, 2).unwrap();
        assert!(r.is_retiring(&base_new));
        assert_eq!(
            r.delete_object(&base_old, &owner, 2),
            Err(RegistryError::Retire("already retiring"))
        );
        assert!(r.object(&base_old).is_some());
        assert!(r.object(&base_new).is_some());

        r.detach_dependency(&dep_key, &base_old, 2);
        assert_eq!(r.complete_retire(&base_new, &[], 3), Ok(None));
        assert!(r.object(&base_old).is_none());
        assert!(r.object(&base_new).is_none());
        assert!(r.replacement(&base_old).is_none());
    }

    #[test]
    fn social_delete_checks_pending_replacement_dependents_before_shredding_grants() {
        use super::super::keys::derive_object_content_key;
        use super::super::pipeline::prepare_sealed_upload;
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(2);
        let ck = derive_object_content_key(&[0x33; 32], 1);
        let up = prepare_sealed_upload(
            b"sealed base object with pending replacement",
            &ck,
            [0x21; 32],
            &P,
            &BudLimits::default(),
            space(),
        )
        .unwrap();
        let old_key = up.record.commitment;
        placed(&mut r, owner, up.record.clone(), 0, 50).unwrap();
        let nft = [0xE3; 32];
        r.bind_nft(nft, owner, Some(owner), &old_key).unwrap();
        r.ack_all(&old_key);

        let nonce = [0x55u8; 32];
        let (row, capsule, secret) = grant_for(&nft, &nonce, &old_key, 25, 0);
        let tag = row.grant_tag;
        r.issue_view_grant(&nft, &nonce, &owner, (row, &capsule), 0)
            .unwrap();
        let auth = GrantShredAuth {
            grant_tag: tag,
            revoke_secret: secret,
        };

        let dep_up = upload(b"dependent child blocking social delete");
        let dep_key = dep_up.record.commitment;
        placed(&mut r, owner, dep_up.record, 0, 50).unwrap();
        r.register_dependency(dep_key, old_key).unwrap();

        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12, 13]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let mut new_rec = up.record;
        new_rec.codec = if new_rec.codec == 0 { 1 } else { 0 };
        new_rec.object_len = new_rec.object_len.saturating_add(3);
        new_rec.commitment = [0xE4; 32];
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &old_key, &new_rec).unwrap())
            .collect();
        r.replace_object(
            (owner, 10_000),
            &old_key,
            new_rec,
            &atts,
            (
                crate::core::transaction::DEFAULT_CHAIN_ID,
                1,
                &validator_keys,
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            ),
        )
        .unwrap();

        assert_eq!(
            r.social_delete(&nft, &owner, &[auth], 2),
            Err(RegistryError::HasDependents)
        );
        assert!(r.grant_row(&tag).is_some());
        assert!(r.active_grant(&tag, 2).is_some());
    }

    #[test]
    fn replace_object_rejects_already_replaced_commitment_preventing_cycles() {
        use super::super::replace::{sign_replace_attestation, ReplaceError};

        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(3);
        let up = upload(b"object for replace cycle prevention test");
        let a_rec = up.record;
        let a_key = a_rec.commitment;
        placed(&mut r, owner, a_rec.clone(), 0, 50).unwrap();
        r.ack_all(&a_key);

        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12, 13]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let mut b_rec = a_rec.clone();
        b_rec.codec = if b_rec.codec == 0 { 1 } else { 0 };
        b_rec.object_len = b_rec.object_len.saturating_add(2);
        b_rec.commitment = [0xE5; 32];
        let atts_ab: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &a_key, &b_rec).unwrap())
            .collect();
        let b_key = r
            .replace_object(
                (addr(10), 10_000),
                &a_key,
                b_rec,
                &atts_ab,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();
        r.ack_all(&b_key);

        let atts_ba: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], &b_key, &a_rec).unwrap())
            .collect();
        assert_eq!(
            r.replace_object(
                (addr(10), 10_000),
                &b_key,
                a_rec,
                &atts_ba,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    2,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            ),
            Err(RegistryError::BadReplacement(
                ReplaceError::CommitmentAlreadyLive
            ))
        );
        assert_eq!(r.resolve_live_object(&a_key).map(|(k, _)| k), Some(b_key));
    }

    #[test]
    fn renew_follows_finalized_and_pending_replacement_to_live_leaf() {
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(1);
        let up = upload(b"renew follows pending and finalized replacement");
        let old_key = up.record.commitment;
        placed(&mut r, owner, up.record.clone(), 0, 10).unwrap();
        r.ack_all(&old_key);
        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12]
            .into_iter()
            .map(|id| {
                (
                    addr(id),
                    crate::validators::operator_public_key(&addr(id)).unwrap(),
                )
            })
            .collect();

        // Propose pending replacement old -> mid (unfinalized).
        let mut mid_rec = up.record;
        mid_rec.codec = if mid_rec.codec == 0 { 1 } else { 0 };
        mid_rec.object_len = mid_rec.object_len.saturating_add(1);
        mid_rec.commitment = [0xE1; 32];
        let atts1: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|id| sign_replace_attestation(addr(id), &addr(id), &old_key, &mid_rec).unwrap())
            .collect();
        let mid_key = r
            .replace_object(
                (addr(10), 10_000),
                &old_key,
                mid_rec,
                &atts1,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();

        // Renewing via `old_key` while pending extends `mid_key` (not `old_key`).
        let mid_exp_before = r.object(&mid_key).unwrap().expires_at;
        let new_exp = r.renew(&old_key, 7).unwrap();
        assert_eq!(new_exp, mid_exp_before + 7);
        assert_eq!(r.object(&mid_key).unwrap().expires_at, new_exp);
        assert_eq!(r.object(&old_key).unwrap().expires_at, 10);

        // Finalize mid_key (`old_key` dropped); renewing via `old_key` still extends `mid_key`.
        r.ack_all(&mid_key);
        assert!(r.object(&old_key).is_none());
        assert_eq!(r.renew(&old_key, 5).unwrap(), new_exp + 5);
        assert_eq!(r.object(&mid_key).unwrap().expires_at, new_exp + 5);
    }

    #[test]
    fn transfer_nft_reference_syncs_pending_predecessor_owner_and_blocks_old_delete() {
        use super::super::replace::sign_replace_attestation;

        let mut r = BudRegistry::with_full_custodians(4);
        let seller = addr(1);
        let buyer = addr(2);
        let nft = [0x9A; 32];
        let up = upload(b"pending replace ownership transfer safety");
        let old_key = up.record.commitment;
        placed(&mut r, seller, up.record.clone(), 0, 50).unwrap();
        r.bind_nft(nft, seller, Some(seller), &old_key).unwrap();
        r.ack_all(&old_key);

        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12]
            .into_iter()
            .map(|id| {
                (
                    addr(id),
                    crate::validators::operator_public_key(&addr(id)).unwrap(),
                )
            })
            .collect();
        let mut new_rec = up.record;
        new_rec.codec = if new_rec.codec == 0 { 1 } else { 0 };
        new_rec.object_len = new_rec.object_len.saturating_add(1);
        new_rec.commitment = [0xE2; 32];
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|id| sign_replace_attestation(addr(id), &addr(id), &old_key, &new_rec).unwrap())
            .collect();
        let new_key = r
            .replace_object(
                (addr(10), 10_000),
                &old_key,
                new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();

        // Transfer NFT from seller -> buyer while replacement is still unfinalized.
        r.transfer_nft_reference(&nft, &seller, &buyer).unwrap();
        assert_eq!(r.object(&new_key).unwrap().owner, buyer);
        assert_eq!(r.object(&old_key).unwrap().owner, buyer);

        // Seller must NOT be able to delete `old_key` (nor indirectly kill buyer's `new_key`).
        assert_eq!(
            r.delete_object(&old_key, &seller, 2),
            Err(RegistryError::NotAuthorized)
        );
        assert!(r.object(&new_key).is_some());
        assert_eq!(r.nft_binding(&nft), Some((new_key, buyer)));
    }

    #[test]
    fn paid_view_consumption_is_single_use_digest_bound_and_survives_snapshot() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"single use paid view content");
        let key = up.record.commitment;
        let lifetime = BudParams::default()
            .paid_view_retention_epochs()
            .saturating_mul(2)
            .saturating_add(20);
        placed(&mut r, addr(1), up.record, 1, lifetime).unwrap();

        let receipt_id = [0xC7; 32];
        let receipt = PaidViewReceipt {
            payer: addr(2),
            object: key,
            receipt_id,
            fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS,
        };
        r.record_paid_view(addr(2), key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 5)
            .unwrap();
        assert!(r.verify_paid_view_at(&receipt, 5));
        assert!(!r.is_paid_view_consumed(&receipt_id));
        let root_unconsumed = r.state_root();

        // First consumption succeeds, flips the consensus state root, and blocks
        // both repeat redemption and duplicate receipt_id re-registration.
        assert!(r.consume_paid_view_at(&receipt, 5));
        assert!(r.is_paid_view_consumed(&receipt_id));
        assert!(r.has_paid_view(&receipt_id));
        let root_consumed = r.state_root();
        assert_ne!(
            root_unconsumed, root_consumed,
            "paid view consumption state must commit into the consensus state root"
        );
        assert!(!r.verify_paid_view(&receipt));
        assert!(!r.verify_paid_view_at(&receipt, 5));
        assert!(!r.consume_paid_view_at(&receipt, 5));
        assert!(matches!(
            r.record_paid_view(addr(2), key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 6),
            Err(RegistryError::InvalidPaidView(_))
        ));

        // Round-trip through serde snapshot (simulating node restart) must keep
        // the receipt marked consumed and preserve the exact state root.
        let encoded = bincode::serialize(&r).expect("serialize BudRegistry");
        let mut restored: BudRegistry =
            bincode::deserialize(&encoded).expect("deserialize BudRegistry");
        assert_eq!(restored.state_root(), root_consumed);
        assert!(restored.is_paid_view_consumed(&receipt_id));
        assert!(!restored.verify_paid_view(&receipt));
        assert!(!restored.consume_paid_view_at(&receipt, 6));

        // Retention sweep still prunes spent records past BudParams::default().paid_view_retention_epochs().
        restored.expire(6 + BudParams::default().paid_view_retention_epochs());
        assert!(!restored.has_paid_view(&receipt_id));
        assert!(!restored.is_paid_view_consumed(&receipt_id));
    }

    /// The custodians `[10..=13; 32]` with two Full newcomers `[30; 32]` and
    /// `[31; 32]` that joined after the placement: where renewals go.
    fn grown_directory() -> Directory {
        let mut holders = BudRegistry::full_directory(4).holders().to_vec();
        for b in [30u8, 31] {
            holders.push(super::super::placement::Holder {
                address: addr(b),
                class: Class::Full,
                quota_bytes: 1 << 40,
                domain: 0,
            });
        }
        Directory::new(holders)
    }

    fn lose(r: &mut BudRegistry, key: &ObjectKey, holder: Address, epoch: u64) {
        r.objects
            .get_mut(key)
            .unwrap()
            .custody
            .flags
            .insert(holder, HolderFlag::Lost { since: epoch });
    }

    #[test]
    fn repairs_take_fresh_symbols_and_a_new_space_once_the_committed_one_runs_out() {
        let mut r = BudRegistry::with_full_custodians(4);
        let content: Vec<u8> = (0u16..1500).map(|i| (i.wrapping_mul(31)) as u8).collect();
        let up = upload(&content);
        let Registered::New(key) = placed(&mut r, addr(1), up.record, 0, 100_000).unwrap() else {
            panic!("a new object");
        };
        r.ack_all(&key);
        let segments = r.object_view(&key).unwrap().segments();
        assert!(segments >= 1);
        let first_end: Vec<u32> = (0..segments)
            .map(|seg| {
                r.object_view(&key)
                    .unwrap()
                    .first_placement(seg)
                    .unwrap()
                    .end_esi()
            })
            .collect();
        assert!(first_end.iter().all(|e| *e < space()));

        // A lost holder's shares are renewed on a newcomer, each from the
        // fresh part of the committed space: past every symbol the first
        // placement used, and never a symbol twice.
        lose(&mut r, &key, addr(10), 3);
        r.begin_epoch(4, [4; 32], [4; 32], grown_directory());
        let renewals = r.objects[&key].custody.renewals.clone();
        assert_eq!(renewals.len(), usize::try_from(segments).unwrap());
        for ren in &renewals {
            let seg = usize::try_from(ren.segment).unwrap();
            assert_eq!(ren.replaces, addr(10));
            assert!([addr(30), addr(31)].contains(&ren.share.validator));
            assert!(ren.share.first_esi >= first_end[seg]);
            assert!(ren.share.first_esi + ren.share.symbols <= space());
            assert_eq!(
                r.objects[&key].custody.cursors[&ren.segment],
                ren.share.first_esi + ren.share.symbols
            );
        }

        // The repair is a constant-size record: holder, range and epoch. It
        // carries no symbol, whatever the share holds.
        let one = bincode::serialize(&renewals[0]).unwrap().len();
        let mut wide = renewals[0];
        wide.share.symbols = u32::MAX / 2;
        assert_eq!(bincode::serialize(&wide).unwrap().len(), one);
        assert!(one <= 160, "a renewal record is {one} bytes");
        let ack = bincode::serialize(&super::super::tx::BudTx::CustodyAck { object: key })
            .unwrap()
            .len();
        assert!(ack <= 64, "a custody acknowledgment is {ack} bytes");

        // The committed space runs out: the next loss marks its segments for
        // a new space instead of reusing a symbol.
        for seg in 0..segments {
            r.objects
                .get_mut(&key)
                .unwrap()
                .custody
                .cursors
                .insert(seg, space());
        }
        lose(&mut r, &key, addr(11), 4);
        r.begin_epoch(5, [5; 32], [5; 32], grown_directory());
        let custody = &r.objects[&key].custody;
        assert_eq!(
            custody.renewals.len(),
            renewals.len(),
            "no symbol is reused"
        );
        assert_eq!(custody.exhausted.len(), usize::try_from(segments).unwrap());
        assert!(r.total_segments_at_risk() >= custody.exhausted.len());

        // Governance opens a new space after the committed one; the renewal
        // drawn next takes its first fresh symbol.
        for seg in 0..segments {
            let first = r.recommit_segment(&key, seg, [0xAB; 32]).unwrap();
            assert_eq!(first, space());
        }
        assert!(r.objects[&key].custody.exhausted.is_empty());
        assert!(r.recommit_segment(&key, segments, [0xAB; 32]).is_err());
        assert!(r.recommit_segment(&key, 0, [0; 32]).is_err());
        r.begin_epoch(6, [6; 32], [6; 32], grown_directory());
        let fresh: Vec<_> = r.objects[&key]
            .custody
            .renewals
            .iter()
            .filter(|ren| ren.replaces == addr(11))
            .copied()
            .collect();
        assert_eq!(fresh.len(), usize::try_from(segments).unwrap());
        for ren in fresh {
            assert!(ren.share.first_esi >= space());
            let in_new_space = r.objects[&key].custody.spaces.iter().any(|sp| {
                sp.segment == ren.segment
                    && ren.share.first_esi >= sp.first_esi
                    && ren.share.first_esi + ren.share.symbols <= sp.first_esi + sp.count
            });
            assert!(in_new_space);
        }
    }

    #[test]
    fn the_registration_is_small_and_a_healthy_object_costs_the_same_at_any_size() {
        // The registration of a 16 GiB object: a record of fixed fields,
        // a lifetime and a gateway. No holder list, no symbol, no per-segment
        // root.
        let params = BudParams::default();
        let len = 16u64 << 30;
        let record = ObjectRecord {
            content_id: super::super::content_id::ContentId {
                kind: super::super::content_id::ContentIdKind::Public,
                digest: [7; 32],
                len,
            },
            object_len: len + 64,
            commitment: [8; 32],
            profile: Profile::P0,
            codec: super::super::bof1::CODEC_RAW,
            symbols_per_segment: super::super::pipeline::committed_symbols(&Profile::P0, &params)
                .unwrap(),
            segments_root: [9; 32],
            reference: Default::default(),
            class: Default::default(),
            placement_rule: 1,
            tail_symbols: 0,
        };
        let segments = Segmentation::new(record.object_len, &record.profile)
            .unwrap()
            .count();
        assert!(segments > 1_000, "{segments} segments");
        let tx = super::super::tx::BudTx::RegisterObject {
            record,
            lifetime_epochs: 1 << 20,
            gateway: Some([3; 32]),
            max_fee: None,
            ticket: None,
        };
        let bytes = bincode::serialize(&tx).unwrap().len();
        assert!(bytes < 1024, "the registration is {bytes} bytes");

        // Per object, a healthy placement keeps the fixed fields and one bit
        // per snapshot holder; the size of the object does not enter it.
        let mut r = BudRegistry::with_full_custodians(4);
        // Bytes no codec shortens (a linear congruential stream), so the
        // large object really spans more segments than the small one.
        let noise = |n: usize| -> Vec<u8> {
            let mut state: u64 = 0x2545_f491_4f6c_dd1d;
            (0..n)
                .map(|_| {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    state.to_be_bytes()[0]
                })
                .collect()
        };
        let small = noise(300);
        let large = noise(20_000);
        let mut keys = Vec::new();
        for content in [&small, &large] {
            let up = upload(content);
            let Registered::New(key) =
                placed(&mut r, addr(1), up.record.clone(), 0, 100_000).unwrap()
            else {
                panic!("a new object");
            };
            r.ack_all(&key);
            keys.push(key);
        }
        let seg_counts: Vec<u64> = keys
            .iter()
            .map(|k| r.object_view(k).unwrap().segments())
            .collect();
        assert!(seg_counts[1] > seg_counts[0], "{seg_counts:?}");
        let state = |k: &ObjectKey| {
            let mut entry = r.objects[k].clone();
            // Open audits are this epoch's work, not the object's state.
            entry.custody.audits.clear();
            assert!(entry.custody_stands());
            assert!(entry.custody.flags.is_empty());
            assert!(entry.custody.renewals.is_empty());
            assert!(entry.custody.cursors.is_empty());
            assert!(entry.custody.spaces.is_empty());
            assert!(entry.custody.exhausted.is_empty());
            (
                bincode::serialize(&entry).unwrap().len(),
                entry.custody.base_bytes(),
                entry.custody.acks.len(),
            )
        };
        let (a_bytes, a_base, a_bits) = state(&keys[0]);
        let (b_bytes, b_base, b_bits) = state(&keys[1]);
        assert_eq!(a_base, b_base);
        assert_eq!(a_bits, b_bits);
        assert_eq!(
            a_bytes, b_bytes,
            "a healthy object costs the same at any size"
        );
        assert!(
            a_bytes <= 512 + a_bits,
            "a healthy object's state is {a_bytes} bytes"
        );
    }

    #[test]
    fn a_deleted_or_expired_object_can_be_uploaded_again_by_anyone() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"content its owner deleted");
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record.clone(), 0, 100).unwrap();
        r.ack_all(&key);
        r.delete_object(&key, &addr(1), 5).unwrap();
        assert_eq!(
            r.tombstone_record(&key),
            Some(Tombstone {
                kind: TombstoneKind::OwnerDeleted,
                epoch: 5
            })
        );
        // Another account uploads the same file: a new record and owner.
        assert_eq!(
            placed(&mut r, addr(2), up.record.clone(), 6, 100),
            Ok(Registered::New(key))
        );
        r.ack_all(&key);
        assert_eq!(r.object(&key).unwrap().owner, addr(2));

        // The paid lifetime ends: the expiry leaves a tombstone that blocks
        // nothing and is pruned after the retention time.
        let end = r.object(&key).unwrap().expires_at;
        r.expire(end + 1);
        assert_eq!(
            r.tombstone_record(&key).map(|t| t.kind),
            Some(TombstoneKind::Expired)
        );
        r.expire(end + 1 + r.params().tombstone_ttl_epochs());
        assert_eq!(r.tombstone(&key), None, "the tombstone is pruned");
        assert_eq!(
            placed(&mut r, addr(3), up.record, end + 2, 100),
            Ok(Registered::New(key))
        );
    }

    #[test]
    fn a_takedown_refuses_the_content_id_whoever_uploads_it() {
        let mut r = BudRegistry::with_full_custodians(4);
        let content = b"public content governance takes down";
        let up = upload(content);
        let key = up.record.commitment;
        let digest = up.record.content_id.digest;
        placed(&mut r, addr(1), up.record.clone(), 0, 100).unwrap();
        r.ack_all(&key);

        // A signed takedown is refused; only governance applies one, and
        // only to public content.
        let tx = super::super::tx::BudTx::Takedown {
            content: up.record.content_id,
        };
        assert_eq!(
            super::super::tx::apply(&mut r, addr(1), tx.clone(), 4),
            Err(RegistryError::NotAuthorized)
        );
        assert!(r.object(&key).is_some());
        let mut sealed = up.record.content_id;
        sealed.kind = ContentIdKind::Sealed;
        assert!(super::super::tx::apply_governance(
            &mut r,
            &super::super::tx::BudTx::Takedown { content: sealed },
            4
        )
        .is_err());
        assert_eq!(
            super::super::tx::apply_governance(&mut r, &tx, 5),
            Ok(super::super::tx::Applied::TakenDown {
                deleted: 1,
                retiring: 0
            })
        );
        assert!(r.object(&key).is_none());
        assert!(r.is_taken_down(&digest));
        assert_eq!(
            r.tombstone_record(&key).map(|t| t.kind),
            Some(TombstoneKind::Takedown)
        );
        // No one uploads it again: not the owner, not another account, not
        // under another coding of the same bytes.
        assert_eq!(
            placed(&mut r, addr(1), up.record.clone(), 6, 100),
            Err(RegistryError::TakenDown)
        );
        assert_eq!(
            placed(&mut r, addr(2), up.record.clone(), 6, 100),
            Err(RegistryError::TakenDown)
        );
        let wider =
            prepare_public_upload(content, &P, &BudLimits::default(), space() + 16).unwrap();
        assert_ne!(wider.record, up.record);
        assert_eq!(
            placed(&mut r, addr(3), wider.record, 6, 100),
            Err(RegistryError::TakenDown)
        );
        // The takedown and its tombstone outlive the retention time.
        r.expire(6 + 2 * r.params().tombstone_ttl_epochs());
        assert!(r.tombstone(&key).is_some());
        assert!(r.is_taken_down(&digest));
    }

    #[test]
    fn a_taken_down_base_stays_for_its_dependents_and_goes_after_them() {
        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(1);
        let base_up = upload(b"a base other objects stand on");
        let dep_up = upload(b"a delta on that base");
        let base = base_up.record.commitment;
        let dep = dep_up.record.commitment;
        placed(&mut r, owner, base_up.record.clone(), 0, 100).unwrap();
        placed(&mut r, owner, dep_up.record, 0, 100).unwrap();
        r.ack_all(&base);
        r.ack_all(&dep);
        r.register_dependency(dep, base).unwrap();

        let (deleted, retiring) = r.takedown(&base_up.record.content_id.digest, 5);
        assert!(deleted.is_empty());
        assert_eq!(retiring, vec![base]);
        assert!(r.is_retiring(&base));
        assert!(r.object(&base).is_some(), "kept for its dependent");
        // It takes no new dependent.
        let other_up = upload(b"another delta");
        let other = other_up.record.commitment;
        placed(&mut r, owner, other_up.record, 0, 100).unwrap();
        assert_eq!(
            r.register_dependency(other, base),
            Err(RegistryError::BadRecord("the base was taken down"))
        );
        // The last dependent goes, and the base goes with the takedown.
        r.delete_object(&dep, &owner, 7).unwrap();
        assert!(r.object(&base).is_none());
        assert!(!r.is_retiring(&base));
        assert_eq!(
            r.tombstone_record(&base),
            Some(Tombstone {
                kind: TombstoneKind::Takedown,
                epoch: 7
            })
        );
    }

    #[test]
    fn retired_sets_return_to_their_size_after_retention() {
        use super::super::grants::{compute_grant_tag, revoke_lock, GrantPolicy};

        let mut r = BudRegistry::with_full_custodians(4);
        let owner = addr(1);
        let up = upload(b"an object many grants name");
        let obj = up.record.commitment;
        placed(&mut r, owner, up.record, 0, 1_000).unwrap();
        r.ack_all(&obj);
        let nft = [0x91u8; 32];
        r.bind_nft(nft, owner, Some(owner), &obj).unwrap();
        let start = r.retired_set_sizes();

        // 100 000 grants open and run out. They share one capsule here: the
        // registry checks a capsule against its row, not against other rows.
        let (template, capsule, _) = grant_for(&nft, &[0u8; 32], &obj, 20, 0);
        let secret = [0x5eu8; 32];
        for i in 0u32..100_000 {
            let mut nonce = [0u8; 32];
            nonce[..4].copy_from_slice(&i.to_le_bytes());
            let grant_tag = compute_grant_tag(&nft, &nonce);
            let row = GrantRow {
                grant_tag,
                revoke_lock: revoke_lock(&grant_tag, &secret),
                policy: GrantPolicy::DIRECT,
                ..template
            };
            r.issue_view_grant(&nft, &nonce, &owner, (row, &capsule), 0)
                .unwrap();
        }
        assert_eq!(r.grants.len(), 100_000);
        // One revoked before its end keeps a record only until then.
        let first = compute_grant_tag(&nft, &[0u8; 32]);
        r.revoke_view_grant(&first, &secret).unwrap();
        assert_eq!(r.retired_set_sizes().1, start.1 + 1);
        r.expire(20);
        assert!(r.grants.is_empty());
        assert_eq!(
            r.retired_set_sizes(),
            start,
            "nothing is kept for expired grants"
        );

        // Declines last their time, and a validator holds a bounded number.
        let mut params = *r.params();
        params.retention.max_declines_per_validator = 2;
        r.set_params(params);
        let id = |b: u8| super::super::content_id::ContentId {
            kind: ContentIdKind::Public,
            digest: [b; 32],
            len: 1,
        };
        // Only a custodian has shares to refuse; anyone else leaves no row.
        let root = r.state_root();
        assert_eq!(
            r.decline(addr(40), &id(1), 21),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(r.state_root(), root);
        r.set_directory(BudRegistry::full_directory(40));
        r.decline(addr(40), &id(1), 21).unwrap();
        r.decline(addr(40), &id(2), 21).unwrap();
        // Said again in the same epoch it changes nothing.
        let root = r.state_root();
        r.decline(addr(40), &id(1), 21).unwrap();
        assert_eq!(r.state_root(), root);
        assert_eq!(
            r.decline(addr(40), &id(3), 21),
            Err(RegistryError::DeclineLimit)
        );
        r.decline(addr(40), &id(1), 22).unwrap();
        r.decline(addr(41), &id(3), 21).unwrap();
        assert_eq!(r.retired_set_sizes().2, start.2 + 3);
        r.expire(23 + r.params().decline_epochs());
        assert_eq!(r.retired_set_sizes().2, start.2);
        r.decline(addr(40), &id(3), 24 + r.params().decline_epochs())
            .unwrap();
    }

    /// `n` blocks of 32 bytes no codec shrinks.
    fn fabric_content(tag: &[u8], n: u64) -> Vec<u8> {
        (0..n)
            .flat_map(|i| hash_fields_bytes(&[tag, &i.to_le_bytes()]))
            .collect()
    }

    /// `content` with a few bytes changed at a place `salt` picks.
    fn near_copy(content: &[u8], salt: u8) -> Vec<u8> {
        let mut out = content.to_vec();
        let at = usize::from(salt).saturating_mul(97) % out.len().saturating_sub(8).max(1);
        for b in out.iter_mut().skip(at).take(8) {
            *b ^= salt | 1;
        }
        out
    }

    fn derived(content: &[u8], base: (&[u8], ObjectKey)) -> PreparedUpload {
        super::super::pipeline::prepare_derived_upload(
            content,
            base,
            &P,
            &BudLimits::default(),
            space(),
        )
        .unwrap()
        .expect("a near copy pays as a delta")
    }

    /// A shared dictionary is a public base: a public post codes against
    /// it and registers as its dependent, while a sealed record naming the
    /// dictionary codec is refused before anything is written.
    #[test]
    fn a_shared_dictionary_serves_public_posts_and_never_sealed_ones() {
        let mut r = BudRegistry::with_full_custodians(4);
        let (alice, bob) = (addr(1), addr(2));
        let samples: Vec<Vec<u8>> = (0..400u32)
            .map(|i| {
                format!(
                    "{{\"schema\":\"budlum.social.post.v1\",\"kind\":\"post\",\"id\":{i},\"author\":\"user{}\",\"visibility\":\"public\",\"lang\":\"en\",\"text\":\"note number {} about {}\"}}",
                    i % 17,
                    i * 7,
                    ["rain", "sun", "code", "music"][(i % 4) as usize]
                )
                .into_bytes()
            })
            .collect();
        let refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
        let dictionary = bud_codec::codecs::train_shared_dictionary(&refs, 4096).unwrap();
        let dict_up = upload(&dictionary);
        let dict = dict_up.record.commitment;
        placed(&mut r, alice, dict_up.record, 0, 100).unwrap();
        r.ack_all(&dict);

        let post = br#"{"schema":"budlum.social.post.v1","kind":"post","id":7001,"author":"user12","visibility":"public","lang":"en","text":"note number 49007 about sun"}"#;
        let post_up = super::super::pipeline::prepare_derived_upload(
            post,
            (&dictionary, dict),
            &P,
            &BudLimits::default(),
            space(),
        )
        .unwrap()
        .expect("a post of the dictionary's kind pays against it");
        assert_eq!(post_up.record.codec, bud_codec::codecs::SHARED_DICTIONARY);

        let mut sealed = post_up.record.clone();
        sealed.content_id = ContentId::sealed(&super::super::content_id::ContentKey([5; 32]), post);
        assert_eq!(
            check_reference_fields(&sealed),
            Err(RegistryError::BadBase(
                "a shared dictionary serves public content only"
            ))
        );
        let mut alone = post_up.record.clone();
        alone.reference.base = None;
        assert!(check_reference_fields(&alone).is_err());

        let post_key = post_up.record.commitment;
        placed(&mut r, bob, post_up.record, 0, 60).unwrap();
        assert_eq!(r.dependents_of(&dict), vec![post_key]);
    }

    /// A decision on the holder bounds reaches the objects registered after
    /// it. Shares are drawn on every read, so it used to name other holders
    /// for the bytes already stored, or none at all.
    #[test]
    fn a_decision_on_the_holder_bounds_leaves_the_placed_objects_where_they_are() {
        let mut r = BudRegistry::with_full_custodians(12);
        let up = |n: u8| {
            prepare_public_upload(
                &[n; 900],
                &P,
                &super::super::limits::BudLimits::default(),
                space(),
            )
            .unwrap()
            .record
        };
        let register = |r: &mut BudRegistry, n: u8, epoch: u64| match r
            .register_placed(addr(1), up(n), epoch, 5_000)
            .unwrap()
        {
            Registered::New(key) => key,
            other => panic!("{other:?}"),
        };
        let old = register(&mut r, 1, 0);
        let shares = r.shares_of(&old);
        let holders = |r: &BudRegistry, key: &ObjectKey| {
            let segment = r.shares_of(key).into_iter().filter(|s| s.segment == 0);
            segment.count()
        };
        assert_eq!(holders(&r, &old), 12);
        // Registered under the old bounds, drawn after the decisions.
        let Registered::New(waiting) = r.register_object(addr(1), up(2), r.epoch(), 5_000).unwrap()
        else {
            panic!("a new object");
        };

        for (key, value) in [
            ("bud.placement.min_full_holders", "6"),
            ("bud.placement.max_full_holders", "6"),
            ("bud.placement.max_mobile_holders", "7"),
            ("bud.placement.max_full_holders", "9"),
            ("bud.placement.max_full_holders", "128"),
            ("bud.placement.min_full_holders", "13"),
        ] {
            let root = r.state_root();
            r.set_params(r.params().with_update(key, value).unwrap());
            assert_ne!(r.state_root(), root, "{key}");
            assert_eq!(r.shares_of(&old), shares, "{key} = {value}");
            let copy: BudRegistry =
                serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
            assert_eq!(copy.state_root(), r.state_root());
            assert_eq!(copy.shares_of(&old), shares);
        }
        assert!(r.object(&old).unwrap().custody_stands());

        r.set_params(
            r.params()
                .with_update("bud.placement.min_full_holders", "5")
                .and_then(|p| p.with_update("bud.placement.max_full_holders", "5"))
                .unwrap(),
        );
        let now = r.epoch();
        let new = register(&mut r, 3, now);
        assert_eq!(holders(&r, &new), 5, "a new object takes the new bound");
        assert_eq!(holders(&r, &waiting), 12);
        assert_eq!(r.shares_of(&old), shares);
    }

    fn replace_keys() -> BTreeMap<Address, Vec<u8>> {
        [10u8, 11, 12, 13]
            .into_iter()
            .map(|v| {
                (
                    addr(v),
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect()
    }

    /// Replace `old` with `new` as `proposer`, attested by three holders.
    fn replace_as(
        r: &mut BudRegistry,
        proposer: Address,
        old: &ObjectKey,
        new: &ObjectRecord,
        epoch: u64,
    ) -> Result<ObjectKey, RegistryError> {
        use super::super::replace::sign_replace_attestation;
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation(addr(v), &[v; 32], old, new).unwrap())
            .collect();
        r.replace_object(
            (proposer, 10_000),
            old,
            new.clone(),
            &atts,
            (
                crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch,
                &replace_keys(),
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            ),
        )
    }

    /// A base `x` owned by `alice` with two public derivatives owned by
    /// others, burned, its successor drawn, both dependents moved and final.
    struct Retired {
        r: BudRegistry,
        alice: Address,
        x: ObjectKey,
        x_nft: NftId,
        /// The NFT on a dependent and the evidence its move needs.
        evidence: LineageEvidence,
        settled: u64,
    }

    fn retire_fixture() -> Retired {
        let mut r = BudRegistry::with_full_custodians(4);
        under_rebase(&mut r);
        let lag = r.params().placement.seed_lag_epochs;
        let (alice, bob, carol) = (addr(1), addr(2), addr(3));
        let base = fabric_content(b"retire base", 96);
        let x_up = upload(&base);
        let x = x_up.record.commitment;
        placed(&mut r, alice, x_up.record, 0, 100).unwrap();
        r.ack_all(&x);
        let x_nft = [0xA1; 32];
        r.bind_nft(x_nft, alice, Some(alice), &x).unwrap();
        let proof_up = upload(b"the zkVM proof of a lineage");
        let proof_object = proof_up.record.commitment;
        placed(&mut r, carol, proof_up.record, 0, 100).unwrap();

        let d1_content = near_copy(&base, 1);
        let d2_content = near_copy(&base, 2);
        let d1_up = derived(&d1_content, (&base, x));
        let d2_up = derived(&d2_content, (&base, x));
        let (d1, d2) = (d1_up.record.commitment, d2_up.record.commitment);
        placed(&mut r, bob, d1_up.record, 0, 60).unwrap();
        placed(&mut r, carol, d2_up.record, 0, 80).unwrap();
        r.ack_all(&d1);
        r.ack_all(&d2);
        let d2_nft = [0xA2; 32];
        r.bind_nft(d2_nft, carol, Some(carol), &d2).unwrap();
        assert_eq!(r.dependents(&x), 2);
        assert_eq!(r.dependents_of(&x), {
            let mut v = vec![d1, d2];
            v.sort_unstable();
            v
        });

        // The last NFT of a base others stand on: the base retires.
        let began = lag + 1;
        assert_eq!(r.burn_reference(&x_nft, &alice, began), Ok(false));
        assert!(r.is_retiring(&x));
        assert!(r.is_burning(&x_nft));
        assert!(r.object(&x).is_some(), "the base serves its dependents");
        assert_eq!(r.retirement(&x).unwrap().successor, None);
        assert_eq!(
            r.burn_reference(&x_nft, &alice, began),
            Err(RegistryError::Retire("the NFT is already burning"))
        );

        // The successor is drawn among the dependents at the seed epoch.
        let drawn_at = began + lag;
        let directory = r.directory.clone();
        r.begin_epoch(drawn_at, [7; 32], [7; 32], directory);
        let (succ, at) = r
            .retirement(&x)
            .unwrap()
            .successor
            .expect("a successor is drawn at the seed epoch");
        assert_eq!(at, drawn_at);
        assert!(succ == d1 || succ == d2);
        let (other, succ_content, other_content) = if succ == d1 {
            (d2, &d1_content, &d2_content)
        } else {
            (d1, &d2_content, &d1_content)
        };

        // The successor stands alone; the other dependent moves onto it.
        let worker = r.retire_worker(&succ, 0).expect("a holder rebases");
        let succ_new_up = upload(succ_content);
        let succ_new = replace_as(&mut r, worker, &succ, &succ_new_up.record, drawn_at).unwrap();
        let other_new_up = derived(other_content, (succ_content, succ_new));
        let other_worker = r.retire_worker(&other, 0).unwrap();
        let other_new =
            replace_as(&mut r, other_worker, &other, &other_new_up.record, drawn_at).unwrap();
        assert_eq!(r.retirement(&x).unwrap().rebases.len(), 2);
        assert_eq!(
            r.complete_retire(&x, &[], drawn_at + 1),
            Err(RegistryError::Retire("dependents still stand on the base"))
        );

        // A checkpoint opens with both records of each move standing; the
        // new copies confirm and every move is final.
        let settled = drawn_at + lag;
        let checkpoint = r.clone();
        let directory = r.directory.clone();
        r.begin_epoch(settled, [8; 32], [8; 32], directory);
        assert!(r.checkpoint_epochs().contains(&settled));
        r.ack_all(&succ_new);
        r.ack_all(&other_new);
        assert_eq!(r.dependents(&x), 0);
        assert_eq!(r.dependents_of(&succ_new), vec![other_new]);
        assert!(r
            .retirement(&x)
            .unwrap()
            .rebases
            .iter()
            .all(|rb| rb.settled_at == Some(settled)));

        let moves = r.retire_moves(&x).unwrap();
        assert_eq!(moves.len(), 1);
        let mv = moves[0];
        assert_eq!(mv.nft, d2_nft);
        assert_eq!(mv.holder, carol);
        assert_eq!(mv.old, d2);
        let (kind, generation) = if succ == d2 {
            (TransitionKind::Succession, 1)
        } else {
            (TransitionKind::Rebind, 0)
        };
        assert_eq!(mv.kind, kind);
        assert_eq!(mv.epoch, settled);
        let content_id = ContentId::public(&d2_content);
        let links = vec![
            Transition {
                kind: TransitionKind::Mint,
                old_object: [0u8; 32],
                new_object: d2,
                content_id,
                epoch: 0,
                generation: 0,
            },
            Transition {
                kind,
                old_object: mv.old,
                new_object: mv.new,
                content_id,
                epoch: mv.epoch,
                generation,
            },
        ];
        let evidence = LineageEvidence {
            nft: d2_nft,
            head: super::super::lineage::head_of(&links),
            links,
            old_inclusion: (settled, checkpoint.prove_object(&mv.old).unwrap()),
            new_inclusion: (settled, checkpoint.prove_object(&mv.new).unwrap()),
            proof_object,
        };
        Retired {
            r,
            alice,
            x,
            x_nft,
            evidence,
            settled,
        }
    }

    #[test]
    fn a_burned_base_retires_through_a_successor_and_completes_on_its_lineage() {
        let Retired {
            mut r,
            alice,
            x,
            x_nft,
            evidence,
            settled,
        } = retire_fixture();
        // The last move must sit behind a later checkpoint.
        assert_eq!(
            r.complete_retire(&x, std::slice::from_ref(&evidence), settled),
            Err(RegistryError::Retire(
                "the last rebase is not behind a checkpoint yet"
            ))
        );
        assert_eq!(
            r.complete_retire(&x, &[], settled + 1),
            Err(RegistryError::Retire("a moved NFT carries no lineage"))
        );
        assert!(
            !r.shares_of(&x).is_empty(),
            "the base is held until it completes"
        );
        assert_eq!(
            r.complete_retire(&x, &[evidence], settled + 1),
            Ok(Some((x_nft, alice)))
        );
        assert!(r.object(&x).is_none());
        // No holder keeps a share of it: a node's symbol store drops what
        // the registry no longer holds at its next block.
        assert!(r.shares_of(&x).is_empty());
        assert!(r.is_tombstoned(&x));
        assert!(!r.is_retiring(&x));
        assert!(!r.is_burning(&x_nft));
        assert!(r.retirement(&x).is_none());
        // The checkpoints close with the last retirement.
        let directory = r.directory.clone();
        r.begin_epoch(settled + 2, [9; 32], [9; 32], directory);
        assert!(r.checkpoint_epochs().is_empty());
    }

    #[test]
    fn a_tampered_lineage_does_not_complete_a_retirement() {
        let Retired {
            mut r,
            x,
            evidence,
            settled,
            ..
        } = retire_fixture();
        let at = settled + 1;
        // A link changed under the head the NFT record holds.
        let mut forged = evidence.clone();
        forged.links[0].epoch = 5;
        assert_eq!(
            r.clone().complete_retire(&x, &[forged], at),
            Err(RegistryError::BadLineage(LineageError::HeadMismatch))
        );
        // A chain that proves its head but not this move.
        let mut elsewhere = evidence.clone();
        elsewhere.links[1].new_object = [0xEE; 32];
        elsewhere.head = super::super::lineage::head_of(&elsewhere.links);
        assert_eq!(
            r.clone().complete_retire(&x, &[elsewhere], at),
            Err(RegistryError::Retire(
                "the lineage's last link is not the move"
            ))
        );
        // Records proven against a root no checkpoint holds.
        let mut unrooted = evidence.clone();
        unrooted.old_inclusion.0 = at + 40;
        assert_eq!(
            r.clone().complete_retire(&x, &[unrooted], at),
            Err(RegistryError::Retire("no checkpoint root at that epoch"))
        );
        // The new record proven in the old record's place.
        let mut swapped = evidence.clone();
        swapped.new_inclusion = swapped.old_inclusion.clone();
        assert_eq!(
            r.clone().complete_retire(&x, &[swapped], at),
            Err(RegistryError::Retire("a record inclusion does not hold"))
        );
        // A record altered after it was proven.
        let mut altered = evidence.clone();
        altered.old_inclusion.1.expires_at += 1;
        assert_eq!(
            r.clone().complete_retire(&x, &[altered], at),
            Err(RegistryError::Retire("a record inclusion does not hold"))
        );
        // A proof that was never recorded.
        let mut unproven = evidence.clone();
        unproven.proof_object = [0xEF; 32];
        assert_eq!(
            r.clone().complete_retire(&x, &[unproven], at),
            Err(RegistryError::Retire("the lineage proof is not recorded"))
        );
        // The honest chain completes.
        assert!(r.complete_retire(&x, &[evidence], at).is_ok());
    }

    #[test]
    fn a_retirement_past_its_deadline_stays_and_its_worker_hands_over() {
        let mut r = BudRegistry::with_full_custodians(4);
        under_rebase(&mut r);
        let owner = addr(1);
        let base = fabric_content(b"deadline base", 96);
        let x_up = upload(&base);
        let x = x_up.record.commitment;
        placed(&mut r, owner, x_up.record, 0, 400).unwrap();
        r.ack_all(&x);
        let d_up = derived(&near_copy(&base, 3), (&base, x));
        let d = d_up.record.commitment;
        placed(&mut r, addr(2), d_up.record, 0, 400).unwrap();
        r.ack_all(&d);

        r.delete_object(&x, &owner, 4).unwrap();
        assert!(r.is_retiring(&x));
        assert_eq!(
            r.delete_object(&x, &owner, 4),
            Err(RegistryError::Retire("already retiring"))
        );
        // The rebase worker is the repair ranking, handed over every 20
        // blocks and around again.
        let first = r.retire_worker(&d, 0).unwrap();
        assert_eq!(r.retire_worker(&d, 19), Some(first));
        let second = r.retire_worker(&d, 20).unwrap();
        assert_ne!(first, second);
        assert!((10u8..=13).any(|b| addr(b) == second));

        // Past the deadline the work is overdue, yet a base others stand
        // on is never deleted.
        let day = r.epochs_per_day();
        assert!(!r.retire_overdue(&x, 4 + day));
        assert!(r.retire_overdue(&x, 5 + day));
        let directory = r.directory.clone();
        r.begin_epoch(5 + day, [3; 32], [3; 32], directory);
        assert!(r.is_retiring(&x));
        assert!(r.object(&x).is_some());
        assert_eq!(r.dependents(&x), 1);
        assert!(r.retirement(&x).unwrap().successor.is_some());
        assert_eq!(
            r.complete_retire(&x, &[], 6 + day),
            Err(RegistryError::Retire("dependents still stand on the base"))
        );
    }

    #[test]
    fn deleted_content_uploads_again_and_is_offered_as_a_base_again() {
        let Retired {
            mut r,
            x,
            evidence,
            settled,
            ..
        } = retire_fixture();
        r.complete_retire(&x, &[evidence], settled + 1).unwrap();
        let base = fabric_content(b"retire base", 96);
        let base_sketch = super::super::reference::sketch(&base).unwrap();
        assert!(r.find_base(&base_sketch).iter().all(|(k, _)| *k != x));
        // Anyone uploads the deleted base again: a new record and owner.
        let again = upload(&base);
        assert_eq!(again.record.commitment, x);
        assert_eq!(
            placed(&mut r, addr(5), again.record, settled + 2, 50),
            Ok(Registered::New(x))
        );
        r.ack_all(&x);
        assert_eq!(r.object(&x).unwrap().owner, addr(5));
        assert_eq!(r.find_base(&base_sketch).first(), Some(&(x, 3)));
        // And a near copy stands on it once more.
        let d_up = derived(&near_copy(&base, 9), (&base, x));
        placed(&mut r, addr(6), d_up.record, settled + 2, 30).unwrap();
        assert_eq!(r.dependents(&x), 1);
    }

    #[test]
    fn sealed_content_is_never_offered_as_a_base() {
        let mut r = BudRegistry::with_full_custodians(4);
        let content = fabric_content(b"private plaintext", 96);
        let plain_sketch = super::super::reference::sketch(&content).unwrap();
        let mut sealed_up = sealed(&content, 0x41);
        assert!(sealed_up.record.reference.sketch.is_none());
        let sealed_key = sealed_up.record.commitment;
        placed(&mut r, addr(1), sealed_up.record.clone(), 0, 50).unwrap();
        r.ack_all(&sealed_key);
        assert!(r.find_base(&plain_sketch).is_empty());
        // A sealed record that carries a sketch is refused outright.
        sealed_up.record.reference.sketch = Some(plain_sketch);
        sealed_up.record.commitment = [0x42; 32];
        assert_eq!(
            r.register_object(addr(1), sealed_up.record, 0, 50),
            Err(RegistryError::BadBase("sealed content carries no sketch"))
        );
        // A public near copy cannot stand on the sealed object either.
        let d_up = derived(&near_copy(&content, 4), (&content, sealed_key));
        assert_eq!(
            r.register_object(addr(1), d_up.record, 0, 50),
            Err(RegistryError::BadBase(
                "a base and its derivative share their visibility"
            ))
        );
        // The same plaintext uploaded public is the only answer.
        let public_up = upload(&content);
        let public_key = public_up.record.commitment;
        placed(&mut r, addr(2), public_up.record, 0, 50).unwrap();
        r.ack_all(&public_key);
        assert_eq!(r.find_base(&plain_sketch), vec![(public_key, 3)]);
    }

    #[test]
    fn a_base_that_refuses_dependents_or_is_full_is_not_offered() {
        let mut r = BudRegistry::with_full_custodians(4);
        let content = fabric_content(b"a base that opts out", 96);
        let s = super::super::reference::sketch(&content).unwrap();
        let mut opt_out = upload(&content);
        opt_out.record.reference.no_base = true;
        let key = opt_out.record.commitment;
        placed(&mut r, addr(1), opt_out.record, 0, 50).unwrap();
        r.ack_all(&key);
        assert!(r.find_base(&s).is_empty());
        let d_up = derived(&near_copy(&content, 5), (&content, key));
        assert_eq!(
            r.register_object(addr(2), d_up.record, 0, 50),
            Err(RegistryError::BadBase("the base refuses dependents"))
        );
        // A derivative never opts out nor carries a sketch: it is no base.
        let mut odd = derived(&near_copy(&content, 6), (&content, key));
        odd.record.reference.no_base = true;
        assert_eq!(
            r.register_object(addr(2), odd.record, 0, 50),
            Err(RegistryError::BadBase("a derivative is never a base"))
        );

        let other = fabric_content(b"a base that fills up", 96);
        let other_sketch = super::super::reference::sketch(&other).unwrap();
        let up = upload(&other);
        let base = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 50).unwrap();
        r.ack_all(&base);
        assert_eq!(r.find_base(&other_sketch), vec![(base, 3)]);
        // Discovery offers a base on the cap admission applies: past the
        // reference module's default it still has room on this chain.
        use super::super::reference::MAX_DEPENDENTS;
        let filler = |i: usize| hash_fields_bytes(&[b"dependent", &i.to_le_bytes()]);
        let cap = r.dependents_cap();
        assert!(cap > MAX_DEPENDENTS);
        r.base_deps
            .entry(base)
            .or_default()
            .extend((0..MAX_DEPENDENTS).map(filler));
        assert_eq!(r.find_base(&other_sketch), vec![(base, 3)]);
        r.base_deps
            .entry(base)
            .or_default()
            .extend((MAX_DEPENDENTS..cap).map(filler));
        assert!(r.find_base(&other_sketch).is_empty());
        let d_up = derived(&near_copy(&other, 7), (&other, base));
        assert_eq!(
            r.register_object(addr(2), d_up.record, 0, 50),
            Err(RegistryError::BadBase("the base has its most dependents"))
        );
    }

    #[test]
    fn an_embedded_link_resolves_to_its_public_object_only() {
        use super::super::embed::EmbeddedLink;
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"a public picture whose preview carries its link");
        let key = up.record.commitment;
        let link = EmbeddedLink::for_object(&key);
        placed(&mut r, addr(1), up.record, 0, 50).unwrap();
        assert_eq!(r.resolve_link(&link), None, "not confirmed yet");
        r.ack_all(&key);
        assert_eq!(r.resolve_link(&link), Some(key));
        // A parsed link from its corner text resolves the same.
        assert_eq!(
            r.resolve_link(&EmbeddedLink::parse(&link.to_text()).unwrap()),
            Some(key)
        );
        // Sealed objects have no preview and are never answered.
        let sealed_up = sealed(b"a sealed object has no preview", 0x51);
        let sealed_key = sealed_up.record.commitment;
        placed(&mut r, addr(1), sealed_up.record, 0, 50).unwrap();
        r.ack_all(&sealed_key);
        assert_eq!(r.resolve_link(&EmbeddedLink::for_object(&sealed_key)), None);
        // A deleted object no longer resolves.
        r.delete_object(&key, &addr(1), 3).unwrap();
        assert_eq!(r.resolve_link(&link), None);
    }

    /// Fresh content of `n` bytes no codec shrinks.
    fn noise(tag: u8, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 32);
        let mut i = 0u64;
        while out.len() < n {
            out.extend_from_slice(&hash_fields_bytes(&[&[tag], &i.to_le_bytes()]));
            i += 1;
        }
        out.truncate(n);
        out
    }

    #[test]
    fn an_ack_batch_with_one_empty_entry_changes_nothing() {
        let mut r = BudRegistry::with_full_custodians(4);
        let mut keys = Vec::new();
        for i in 0..2u8 {
            let up = upload(&noise(0x40 + i, 400));
            keys.push(up.record.commitment);
            placed(&mut r, addr(1), up.record, 0, 40).unwrap();
        }
        keys.sort_unstable();
        let holder = addr(10);
        assert!(keys.iter().all(|k| r.ack_would_confirm(k, &holder)));
        let before = r.state_root();
        let unknown = [0xff; 32];
        let mut with_empty = keys.clone();
        with_empty.push(unknown);
        assert_eq!(
            r.ack_batch(&with_empty, &holder),
            Err(RegistryError::AckConfirmsNothing { object: unknown })
        );
        assert_eq!(
            r.ack_batch(&[keys[1], keys[0]], &holder),
            Err(RegistryError::BadAckBatch(
                "the objects are not strictly ascending"
            ))
        );
        assert_eq!(
            r.ack_batch(&[keys[0], keys[0]], &holder),
            Err(RegistryError::BadAckBatch(
                "the objects are not strictly ascending"
            ))
        );
        assert_eq!(
            r.ack_batch(&[], &holder),
            Err(RegistryError::BadAckBatch("an empty batch"))
        );
        let too_many: Vec<ObjectKey> = (0..=MAX_ACK_BATCH)
            .map(|i| hash_fields_bytes(&[&i.to_le_bytes()]))
            .collect();
        assert!(matches!(
            r.ack_batch(&too_many, &holder),
            Err(RegistryError::BadAckBatch(_))
        ));
        assert_eq!(r.state_root(), before, "a refused batch changes nothing");
        assert!(keys.iter().all(|k| r.ack_would_confirm(k, &holder)));

        // A stranger confirms nothing.
        assert_eq!(
            r.ack_batch(&keys, &addr(99)),
            Err(RegistryError::AckConfirmsNothing { object: keys[0] })
        );
        assert_eq!(r.ack_batch(&keys, &holder), Ok(2));
        assert!(keys.iter().all(|k| !r.ack_would_confirm(k, &holder)));
        // A second batch over shares already confirmed is refused whole.
        assert_eq!(
            r.ack_batch(&keys, &holder),
            Err(RegistryError::AckConfirmsNothing { object: keys[0] })
        );
        // Every holder confirms: the objects stand.
        for h in 11..14 {
            assert_eq!(r.ack_batch(&keys, &addr(h)), Ok(2));
        }
        assert!(keys.iter().all(|k| r.object(k).unwrap().custody_confirmed));
    }

    #[test]
    fn a_renewed_derivative_keeps_its_base_alive() {
        let mut r = BudRegistry::with_full_custodians(4);
        let base_content = fabric_content(b"renew-base", 64);
        let base_up = upload(&base_content);
        let base = base_up.record.commitment;
        placed(&mut r, addr(1), base_up.record, 0, 20).unwrap();
        r.ack_all(&base);
        let near = near_copy(&base_content, 3);
        let dep_up = derived(&near, (&base_content, base));
        let dep = dep_up.record.commitment;
        placed(&mut r, addr(2), dep_up.record, 0, 20).unwrap();
        r.ack_all(&dep);
        assert_eq!(r.object(&base).unwrap().expires_at, 20);

        let new_end = r.renew(&dep, 100).unwrap();
        assert_eq!(new_end, 120);
        assert_eq!(
            r.object(&base).unwrap().expires_at,
            new_end,
            "the base is bonded to the derivative's new end"
        );
        // The renewal fee is the derivative's own plus the base's extension.
        let fees = r.params.fee_schedule();
        let own = renewal_fee_epochs(
            r.object(&dep)
                .unwrap()
                .endowment
                .fee_record
                .user_physical_bytes,
            10,
            &fees,
        )
        .unwrap();
        let ext = renewal_fee_epochs(
            r.object(&base)
                .unwrap()
                .endowment
                .fee_record
                .user_physical_bytes,
            10,
            &fees,
        )
        .unwrap();
        assert_eq!(r.renewal_fee(&dep, 10), Ok(own + ext));

        r.expire(60);
        assert!(
            r.object(&base).is_some(),
            "the base outlives its derivative"
        );
        assert!(r.object(&dep).is_some());
        r.expire(200);
        assert!(r.object(&dep).is_none());
        // A base still stood on when its pass began is tried again at the
        // next epoch's pass, and goes then.
        r.expire(201);
        assert!(r.object(&base).is_none());
    }

    #[test]
    fn expiry_reads_only_what_is_due_and_keeps_its_order() {
        let mut r = BudRegistry::with_full_custodians(4);
        let mut keys = Vec::new();
        for (i, lifetime) in [5u64, 5, 9, 5].into_iter().enumerate() {
            let up = upload(&noise(i as u8, 300));
            keys.push(up.record.commitment);
            placed(&mut r, addr(1), up.record, 0, lifetime).unwrap();
        }
        r.renew(&keys[3], 20).unwrap();
        let mut due = vec![keys[0], keys[1]];
        due.sort_unstable();
        assert_eq!(r.expire(7), due, "only what is due, in key order");
        assert!(r.object(&keys[2]).is_some());
        assert!(r.object(&keys[3]).is_some(), "renewed");
        // The renewed object waits in the index at its new end.
        assert!(r.local.expiry.values().any(|set| set.contains(&keys[3])));
        assert_eq!(r.expire(11), vec![keys[2]]);
        assert_eq!(r.expire(26), vec![keys[3]]);
        assert!(r.local.expiry.is_empty());
    }

    #[test]
    fn a_fee_that_overflows_is_refused_by_name() {
        let r = BudRegistry::with_full_custodians(4);
        let up = upload(b"overflowing fee");
        let mut huge = up.record.clone();
        huge.object_len = 1 << 60;
        assert_eq!(
            r.registration_fee(&huge, u64::MAX / 2),
            Err(RegistryError::FeeOverflow)
        );
        assert!(matches!(
            r.storage_plan(1 << 60, u64::MAX / 2, 0, None, Durability::Kale),
            Err(RegistryError::FeeOverflow)
        ));
        // An object past the chain's ceiling is refused for its length
        // first; one within it whose fee does not fit, for the fee.
        let mut r = r;
        assert_eq!(
            r.register_object(addr(1), huge, 0, u64::MAX / 2),
            Err(RegistryError::BadRecord(
                "object length exceeds the chain ceiling"
            ))
        );
        let mut largest = up.record;
        largest.object_len = r.params().limits.max_object_bytes;
        assert_eq!(
            r.register_object(addr(1), largest, 0, u64::MAX / 2),
            Err(RegistryError::FeeOverflow),
            "a fee that does not fit is never charged as zero"
        );
        assert_eq!(r.object_count(), 0);
    }

    #[test]
    fn a_lifetime_that_overflows_the_epoch_is_refused() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"overflowing lifetime");
        let key = up.record.commitment;
        assert_eq!(
            r.register_object(addr(1), up.record.clone(), 5, u64::MAX),
            Err(RegistryError::LifetimeOverflow)
        );
        placed(&mut r, addr(1), up.record, 5, 10).unwrap();
        assert_eq!(
            r.renew(&key, u64::MAX),
            Err(RegistryError::LifetimeOverflow)
        );
        assert_eq!(r.object(&key).unwrap().expires_at, 15, "nothing changed");
        // A renewal has no floor: one epoch extends.
        assert_eq!(r.renew(&key, 1), Ok(16));
    }

    #[test]
    fn a_lifetime_below_the_placement_window_is_refused_by_name() {
        let r = BudRegistry::with_full_custodians(4);
        let up = prepare_public_upload(
            b"lifetime floor",
            &Profile::P0,
            &BudLimits::default(),
            super::super::pipeline::committed_symbols(&Profile::P0, &BudParams::default()).unwrap(),
        )
        .unwrap();
        let min_epochs = r.params().min_lifetime_epochs();
        assert_eq!(min_epochs, 16);
        assert_eq!(
            r.check_public_registration(&up.record, min_epochs - 1),
            Err(RegistryError::LifetimeTooShort { min_epochs })
        );
        assert_eq!(r.check_public_registration(&up.record, min_epochs), Ok(()));
    }

    #[test]
    fn a_lifetime_of_ten_thousand_years_is_accepted_and_priced() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"ten thousand years");
        let key = up.record.commitment;
        let lifetime = 10_000 * 365 * r.params().epochs_per_day();
        let fee = r.registration_fee(&up.record, lifetime).unwrap();
        let physical = FeeRecord::from_rule(&up.record, None).user_physical_bytes;
        assert_eq!(
            fee,
            storage_fee_for_epochs(physical, lifetime, &r.params().fee_schedule()).unwrap()
        );
        assert!(fee > r.params().fees.min_fee);
        placed(&mut r, addr(1), up.record, 0, lifetime).unwrap();
        assert_eq!(r.object(&key).unwrap().expires_at, lifetime);
        assert_eq!(
            r.object(&key).unwrap().endowment.total_deposited
                + r.object(&key).unwrap().endowment.gateway_paid,
            fee
        );
    }

    #[test]
    fn a_record_with_a_foreign_profile_is_refused_on_a_public_network() {
        let r = BudRegistry::with_full_custodians(4);
        let up = upload(b"small profile");
        assert_eq!(
            r.check_public_registration(&up.record, 100),
            Err(RegistryError::ForeignProfile)
        );
        let mut forged = up.record;
        forged.profile.id = 0;
        forged.profile.symbol_size = 2910;
        assert_eq!(
            r.check_public_registration(&forged, 100),
            Err(RegistryError::ForeignProfile),
            "an id is checked field by field against its registered profile"
        );
    }

    #[test]
    fn a_petabyte_record_registers_in_constant_work() {
        let mut r = BudRegistry::with_full_custodians(4);
        let up = upload(b"one petabyte");
        let mut record = up.record;
        record.object_len = 1 << 50;
        record.content_id.len = 1 << 50;
        // 2^50 bytes of the test profile is 2^39 segments: any loop over
        // them would never finish.
        let seg = Segmentation::new(record.object_len, &record.profile).unwrap();
        assert_eq!(seg.count(), 1 << 39);
        let fee = r.registration_fee(&record, 100).unwrap();
        let plan = r
            .storage_plan(1 << 50, 100, 0, None, Durability::Kale)
            .unwrap();
        // A plan prices the canonical profile, whatever profile a record
        // was coded under.
        assert_eq!(
            plan.standalone.segments,
            Segmentation::new(1 << 50, &Profile::P0).unwrap().count()
        );
        assert_eq!(
            FeeRecord::from_layout(1 << 50, &Profile::P0, None).user_physical_bytes,
            plan.standalone.user_physical_bytes
        );
        assert!(fee > 0);
        // One object stops at the chain's ceiling (longer content is stored
        // as parts under a map); the largest one registers in the same
        // constant work.
        let largest = r.params().limits.max_object_bytes;
        record.object_len = largest;
        record.content_id.len = largest;
        assert!(matches!(
            r.register_object(addr(1), record, 0, 100),
            Ok(Registered::New(_))
        ));
        assert_eq!(r.stored_object_bytes(), u128::from(largest));
    }

    #[test]
    fn a_lost_holder_of_a_thousand_segments_renews_in_linear_work() {
        let mut r = BudRegistry::with_full_custodians(4);
        let content = noise(7, 1000 * 2048);
        let up = upload(&content);
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 100).unwrap();
        r.ack_all(&key);
        let segments = r.object_view(&key).unwrap().segments();
        assert!(segments >= 1000);
        let lost = addr(10);
        let held = r.holder_shares(&key, &lost).len();
        assert!(held > 0);
        // Placement spreads every segment over every Full custodian, so a
        // lost share moves to one that joined after it was drawn.
        r.directory = BudRegistry::full_directory(8);
        r.objects
            .get_mut(&key)
            .unwrap()
            .custody
            .flags
            .insert(lost, HolderFlag::Lost { since: 5 });
        r.renew_object(&key, 5);
        let renewals = r.object(&key).unwrap().custody.renewals.len();
        assert_eq!(renewals, held, "one renewal per lost share");
        // A second pass finds every share waiting and adds nothing.
        r.renew_object(&key, 5);
        assert_eq!(r.object(&key).unwrap().custody.renewals.len(), renewals);
    }

    #[test]
    fn a_registration_beyond_the_networks_capacity_is_refused() {
        let mut r = BudRegistry::with_full_custodians(4);
        let mut params = *r.params();
        // 4 Full custodians of 1 TiB hold 3 TiB; fill one part per million.
        params.placement.capacity_fill_ppm = 1;
        r.set_params(params);
        let fillable = (3u128 << 40) / 1_000_000;
        assert_eq!(u128::from(r.capacity_left()), fillable);
        let up = prepare_public_upload(
            b"capacity",
            &Profile::P0,
            &BudLimits::default(),
            super::super::pipeline::committed_symbols(&Profile::P0, &params).unwrap(),
        )
        .unwrap();
        let mut big = up.record;
        big.object_len = u64::try_from(fillable).unwrap() + 1;
        assert_eq!(
            r.check_public_registration(&big, 100),
            Err(RegistryError::CapacityExceeded {
                capacity_left: u64::try_from(fillable).unwrap()
            })
        );
        big.object_len -= 1;
        assert_eq!(r.check_public_registration(&big, 100), Ok(()));
    }

    #[test]
    fn a_renewal_is_never_refused_for_fullness() {
        let mut r = BudRegistry::with_full_custodians(4);
        let mut params = BudParams::NEW_CHAIN;
        params.placement.capacity_fill_ppm = 10;
        params.fees.surge_start_ppm = 1;
        r.set_params(params);
        let plan =
            super::super::pipeline::SpacePlan::of(&Profile::P0, &params, 0, Durability::Kale)
                .unwrap();
        // Four holders of 1 TiB admit 44 MB; these take over half of it.
        let up = |seed: u8| {
            prepare_public_upload(
                &noise(seed, 16 << 20),
                &Profile::P0,
                &BudLimits::default(),
                plan,
            )
            .unwrap()
            .record
        };
        let (first, second) = (up(1), up(2));
        assert_eq!(r.check_public_registration(&first, 600_000), Ok(()));
        let empty = r.registration_fee(&first, 600_000).unwrap();
        let key = first.commitment;
        r.register_object(addr(1), first, 0, 600_000).unwrap();
        assert!(matches!(
            r.check_public_registration(&second, 600_000),
            Err(RegistryError::CapacityExceeded { .. })
        ));
        // The epoch is priced by what it found; the next one sees the object.
        assert_eq!(r.renewal_fee(&key, 600_000).unwrap(), empty);
        let directory = r.directory.clone();
        r.begin_epoch(1, [1; 32], [1; 32], directory);
        let quota = 4u128 << 40;
        let taken = u128::from(
            r.object(&key)
                .unwrap()
                .endowment
                .fee_record
                .user_physical_bytes,
        );
        assert_eq!(
            u128::from(r.price_fullness_ppm()),
            taken * 1_000_000 / quota
        );
        let dearer = r.renewal_fee(&key, 600_000).unwrap();
        assert!(dearer > empty, "{dearer} against {empty}");
        assert!(r.renew(&key, 600_000).is_ok());
        let plan = r
            .storage_plan(1 << 20, 600_000, 1, None, Durability::Kale)
            .unwrap();
        assert_eq!(plan.price_fullness_ppm, r.price_fullness_ppm());
        assert!(plan.price_x100 > 100);
        // The price is state: a node that restarts charges the same.
        let bytes = bincode::serialize(&r).unwrap();
        let back: BudRegistry = bincode::deserialize(&bytes).unwrap();
        assert_eq!(back.renewal_fee(&key, 600_000), Ok(dearer));
        assert_eq!(back.state_root(), r.state_root());
    }

    #[test]
    fn capacity_follows_the_smallest_full_quota_and_the_fault_base() {
        use super::super::placement::Holder;
        let tib = 1u64 << 40;
        let full = |a: u8, q: u64| Holder {
            address: [a; 32],
            class: Class::Full,
            quota_bytes: q,
            domain: 0,
        };
        let eight = Directory::new((0..8).map(|i| full(i, tib)).collect());
        assert_eq!(directory_capacity(&eight, 128), 6 * u128::from(tib));
        let four = Directory::new((0..4).map(|i| full(i, tib)).collect());
        assert_eq!(directory_capacity(&four, 128), 3 * u128::from(tib));
        // The smallest Full quota sets the scale; a quota below the Full
        // floor reads as the floor; Mobile holders do not count.
        let mixed = Directory::new(vec![
            full(1, 5 * tib),
            full(2, 2 * tib),
            full(3, 3 * tib),
            full(4, 1),
            Holder {
                address: [9; 32],
                class: Class::Mobile,
                quota_bytes: 1,
                domain: 0,
            },
        ]);
        assert_eq!(directory_capacity(&mixed, 128), 3 * u128::from(tib));
        // `n'` is capped by the most Full holders a segment is spread over.
        assert_eq!(directory_capacity(&eight, 4), u128::from(tib) * 8 * 3 / 4);
        assert_eq!(directory_capacity(&Directory::default(), 128), 0);
        let mut r = BudRegistry::with_full_custodians(8);
        assert_eq!(r.capacity_bytes(), 6 * u128::from(tib));
        r.set_params(BudParams::TESTNET);
        assert_eq!(
            u128::from(r.capacity_left()),
            6 * u128::from(tib) * 800_000 / 1_000_000
        );
    }

    #[test]
    fn the_stored_bytes_counter_equals_the_sum_of_live_objects() {
        let mut r = BudRegistry::with_full_custodians(4);
        let sum = |r: &BudRegistry| -> u128 {
            r.objects
                .values()
                .map(|o| u128::from(o.record.object_len))
                .sum()
        };
        let mut keys = Vec::new();
        for i in 0..5u8 {
            let up = upload(&noise(40 + i, 500 + usize::from(i) * 300));
            keys.push(up.record.commitment);
            placed(&mut r, addr(1), up.record, 0, 10 + u64::from(i)).unwrap();
            assert_eq!(r.stored_object_bytes(), sum(&r));
        }
        r.ack_all(&keys[0]);
        r.delete_object(&keys[0], &addr(1), 4).unwrap();
        assert_eq!(r.stored_object_bytes(), sum(&r));
        r.expire(12);
        assert_eq!(r.stored_object_bytes(), sum(&r));
        // A snapshot reload rebuilds the counter from the objects.
        let json = serde_json::to_string(&r).unwrap();
        let back: BudRegistry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.stored_object_bytes(), sum(&r));
        assert_eq!(back.local.expiry, r.local.expiry);
    }

    #[test]
    fn a_custody_page_is_bounded_and_resumes_at_its_cursor() {
        let mut r = BudRegistry::with_full_custodians(4);
        for i in 0..5u8 {
            let up = upload(&noise(80 + i, 400));
            placed(&mut r, addr(1), up.record, 0, 50).unwrap();
        }
        let holder = addr(10);
        let first = r.custody_page(&holder, None, 2, false);
        assert_eq!(first["count"], 2);
        let cursor: ObjectKey = hex::decode(first["next_cursor"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let second = r.custody_page(&holder, Some(cursor), 10, false);
        assert_eq!(second["count"], 3);
        assert!(second["next_cursor"].is_null());
        // Nothing is acknowledged yet: every object waits on the holder.
        assert_eq!(r.custody_page(&holder, None, 256, true)["count"], 5);
        let all: Vec<ObjectKey> = r.objects.keys().copied().collect();
        for key in &all {
            r.ack_all(key);
        }
        assert_eq!(r.custody_page(&holder, None, 256, true)["count"], 0);
        assert_eq!(r.custody_page(&holder, None, 100_000, false)["count"], 5);
    }

    /// Every answer read off a view without ranking its segments is the one
    /// the segments give, and the sums kept with a row are the row's own,
    /// through random releases, losses, renewals and acknowledgements.
    #[test]
    fn what_a_view_answers_without_a_walk_is_what_the_walk_says() {
        use super::super::placement::Holder;
        let directory = |full: u8, mobile: u16| {
            let mut holders = BudRegistry::full_directory(full).holders().to_vec();
            holders.extend((0..mobile).map(|i| {
                let mut address = [0xC0; 32];
                address[1..3].copy_from_slice(&i.to_be_bytes());
                Holder {
                    address,
                    class: Class::Mobile,
                    quota_bytes: 1 << 40,
                    domain: 0,
                }
            }));
            Directory::new(holders)
        };
        let check = |r: &BudRegistry| -> bool {
            let mut uniform = true;
            let mut sums = (0u64, 0u64, 0usize);
            for (key, obj) in r.objects.iter() {
                let Some(view) = r.view(obj) else {
                    continue;
                };
                let live: Vec<LiveShare> = (0..view.segments())
                    .flat_map(|s| view.live_shares(s))
                    .collect();
                let mut symbols: BTreeMap<Address, u64> = BTreeMap::new();
                for s in &live {
                    *symbols.entry(s.share.validator).or_default() += u64::from(s.share.symbols);
                    let bytes = u64::from(s.share.symbols) * u64::from(P.symbol_size);
                    match s.share.class {
                        Class::Full => sums.0 += bytes,
                        Class::Mobile => sums.1 += bytes,
                    }
                }
                let told: BTreeMap<Address, u64> = view
                    .holder_symbols()
                    .into_iter()
                    .map(|(h, (_, n))| (h, n))
                    .collect();
                assert_eq!(told, symbols);
                let first: BTreeSet<Address> = (0..view.segments())
                    .flat_map(|s| view.first_placement(s).unwrap().shares)
                    .map(|s| s.validator)
                    .collect();
                assert_eq!(view.first_holders(), first);
                let asked: Vec<Address> = view
                    .directory
                    .holders()
                    .iter()
                    .map(|h| h.address)
                    .chain(obj.custody.renewals.iter().map(|n| n.share.validator))
                    .chain([[0xEE; 32]])
                    .collect();
                // A crowd is sampled: each question walks the object.
                let step = asked.len().div_ceil(24);
                for h in asked.iter().rev().step_by(step) {
                    let held: BTreeSet<u64> = live
                        .iter()
                        .filter(|s| s.share.validator == *h)
                        .map(|s| s.segment)
                        .collect();
                    assert_eq!(view.segments_held_by(&BTreeSet::from([*h])), held);
                    assert_eq!(view.first_holds(h), first.contains(h));
                    assert!(view.may_hold(h) || held.is_empty());
                }
                let lost: BTreeSet<Address> = obj
                    .custody
                    .flags
                    .iter()
                    .filter(|(_, f)| matches!(f, HolderFlag::Lost { .. }))
                    .map(|(h, _)| *h)
                    .collect();
                let mut risk: BTreeSet<u64> = live
                    .iter()
                    .filter(|s| lost.contains(&s.share.validator))
                    .map(|s| s.segment)
                    .collect();
                risk.extend(
                    obj.custody
                        .renewals
                        .iter()
                        .filter(|n| !n.acked)
                        .map(|n| n.segment),
                );
                risk.extend(obj.custody.exhausted.iter().copied());
                assert_eq!(r.segments_at_risk(key), risk.len());
                sums.2 += risk.len();
                uniform &= first.len() == view.directory.holders().len()
                    && live.len() >= first.len() * view.segments() as usize;
            }
            assert_eq!(r.custody_bytes_by_class(), (sums.0, sums.1));
            assert_eq!(r.total_segments_at_risk(), sums.2);
            uniform
        };
        let mut shapes = [0u32; 2];
        // Four Full holders and few Mobile ones hold every segment; with
        // ninety Mobile ones a segment has no room for them all.
        for (seed, mobile, steps) in [(1u32, 0u16, 40), (2, 3, 40), (3, 90, 12)] {
            let mut x = seed.wrapping_mul(2_654_435_761);
            let mut draw = move |n: usize| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as usize % n
            };
            let mut r = BudRegistry {
                directory: directory(5, mobile),
                ..BudRegistry::default()
            };
            let mut keys = Vec::new();
            for i in 0..2u8 {
                let up = upload(&noise(120 + i, 300 + 9_000 * usize::from(i)));
                keys.push(up.record.commitment);
                placed(&mut r, addr(1), up.record, 0, 100_000).unwrap();
            }
            let mut epoch = r.epoch();
            for _ in 0..steps {
                let key = keys[draw(keys.len())];
                let view = r.object_view(&key).unwrap();
                let mut who: Vec<Address> = view.first_holders().into_iter().take(9).collect();
                who.extend(view.custody.renewals.iter().map(|n| n.share.validator));
                let segments = view.segments() as usize;
                let holder = who[draw(who.len())];
                match draw(6) {
                    0 | 1 => {
                        let segment = Some(draw(segments) as u64);
                        r.release_shares(&holder, &key, segment, 0, epoch).unwrap();
                    }
                    2 => {
                        r.release_shares(&holder, &key, None, 0, epoch).unwrap();
                    }
                    3 | 4 => {
                        for h in who {
                            r.ack(&key, &h).unwrap();
                        }
                    }
                    _ => {
                        epoch += 1;
                        let joined = 5 + draw(4) as u8;
                        r.begin_epoch(
                            epoch,
                            [epoch as u8; 32],
                            [epoch as u8; 32],
                            directory(joined, mobile),
                        );
                    }
                }
                shapes[usize::from(check(&r))] += 1;
            }
            assert!(r
                .objects
                .values()
                .any(|o| o.custody.renewals.iter().any(|n| n.acked)));
        }
        assert!(shapes.iter().all(|n| *n > 0), "{shapes:?}");
    }

    /// Any account signs `ReleaseShares`. One without a share changes no
    /// byte of the state, and a holder that gave everything up has nothing
    /// more to give.
    #[test]
    fn a_stranger_releases_nothing_and_leaves_no_row() {
        let mut r = BudRegistry::with_full_custodians(5);
        let up = upload(&noise(77, 3_000));
        let key = up.record.commitment;
        placed(&mut r, addr(1), up.record, 0, 50).unwrap();
        r.ack_all(&key);
        let before = r.state_root();
        for segment in [None, Some(0), Some(u64::MAX)] {
            assert_eq!(r.release_shares(&[0xEE; 32], &key, segment, 1, 4), Ok(0));
        }
        assert_eq!(r.state_root(), before);
        // A holder's own quota still falls, and never below zero.
        let holder = addr(10);
        r.set_validator_quota(holder, 100);
        let held = r.release_shares(&holder, &key, None, 40, 4).unwrap();
        assert!(held > 0);
        assert_eq!(r.validator_quota(&holder), 60);
        let after = r.state_root();
        assert_eq!(r.release_shares(&holder, &key, None, 0, 4), Ok(0));
        assert_eq!(r.state_root(), after);
        r.release_shares(&holder, &key, None, 1_000, 4).unwrap();
        assert_eq!(r.validator_quota(&holder), 0);
    }

    /// A page is bounded by the segments it works out, not only by the rows
    /// it returns, and following its cursors still finds every object.
    #[test]
    fn a_custody_page_bounds_its_work_and_the_cursors_lose_nothing() {
        let mut r = BudRegistry::with_full_custodians(4);
        let mut up = upload(b"one record of many segments");
        // 900 segments of the test profile: two objects fit a page.
        up.record.object_len = 900 * P.segment_bytes();
        for i in 0..7u8 {
            let mut record = up.record.clone();
            record.commitment = [i + 1; 32];
            record.content_id.digest = [i + 1; 32];
            placed(&mut r, addr(1), record, 0, 50).unwrap();
        }
        let holder = addr(10);
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            let page = r.custody_page(&holder, cursor, 256, false);
            pages += 1;
            for o in page["objects"].as_array().unwrap() {
                assert_eq!(o["shares"].as_array().unwrap().len(), 900);
                seen.push(o["commitment"].as_str().unwrap().to_owned());
            }
            let Some(next) = page["next_cursor"].as_str() else {
                break;
            };
            cursor = Some(hex::decode(next).unwrap().try_into().unwrap());
        }
        let all: Vec<String> = r.objects.keys().map(hex::encode).collect();
        assert_eq!(seen, all);
        assert_eq!(pages, 4);
        // Whoever has no share is answered in one page, without a walk.
        let none = r.custody_page(&[0xEE; 32], None, 256, false);
        assert_eq!(none["count"], 0);
        assert!(none["next_cursor"].is_null());
    }

    /// A base `x` of `alice` on the testnet rules, placed and acknowledged.
    fn handover_base(r: &mut BudRegistry, tag: &[u8], lifetime: u64) -> (Vec<u8>, ObjectKey) {
        let content = fabric_content(tag, 96);
        let up = upload(&content);
        let x = up.record.commitment;
        placed(r, addr(1), up.record, 0, lifetime).unwrap();
        r.ack_all(&x);
        (content, x)
    }

    /// Run the epoch step of `epoch` with the selection seed `seed`.
    fn step_with_seed(r: &mut BudRegistry, epoch: u64, seed: [u8; 32]) {
        let directory = r.directory.clone();
        r.begin_epoch(epoch, seed, seed, directory);
    }

    #[test]
    fn an_owner_delete_hands_the_object_to_a_standing_nft_holder() {
        let mut r = BudRegistry::with_full_custodians(4);
        assert_eq!(r.params().reference.retire_mode, RetireMode::Handover);
        let lag = r.params().placement.seed_lag_epochs;
        let (alice, bob) = (addr(1), addr(2));
        let (_, x) = handover_base(&mut r, b"handed over by delete", 400);
        r.bind_nft([0xB1; 32], bob, Some(bob), &x).unwrap();
        let record = r.object(&x).unwrap().record.clone();
        assert_eq!(r.standing(&x), BTreeSet::from([bob]));
        // Only the owner deletes; the delete hands over instead.
        assert_eq!(
            r.delete_object(&x, &bob, 3),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(r.removal(&x), Removal::Handover);
        r.delete_object(&x, &alice, 3).unwrap();
        assert!(r.is_retiring(&x));
        let ret = r.retirement(&x).unwrap();
        assert_eq!((ret.mode, ret.began_at), (RetireMode::Handover, 3));
        assert_eq!(r.tombstone(&x), None);
        assert_eq!(r.nft_binding(&[0xB1; 32]), Some((x, bob)));
        // A retiring object takes no new reference.
        assert!(r.bind_nft([0xB2; 32], bob, Some(bob), &x).is_err());
        // Nothing moves before the seed epoch.
        step_with_seed(&mut r, 3 + lag - 1, [1; 32]);
        assert_eq!(r.object(&x).unwrap().owner, alice);
        // At the seed epoch the one standing on it owns it.
        step_with_seed(&mut r, 3 + lag, [1; 32]);
        let obj = r.object(&x).unwrap();
        assert_eq!(obj.owner, bob);
        assert_eq!(obj.record, record, "the commitment and its shares stay");
        assert!(!r.is_retiring(&x));
        assert!(r.retirement(&x).is_none());
        assert_eq!(r.nft_binding(&[0xB1; 32]), Some((x, bob)));
        assert_eq!(r.tombstone(&x), None);
    }

    #[test]
    fn a_base_with_a_foreign_dependent_is_handed_over_not_deleted() {
        let mut r = BudRegistry::with_full_custodians(4);
        let lag = r.params().placement.seed_lag_epochs;
        let (alice, bob) = (addr(1), addr(2));
        let (content, x) = handover_base(&mut r, b"a base bob builds on", 400);
        let d_up = derived(&near_copy(&content, 7), (&content, x));
        let d = d_up.record.commitment;
        placed(&mut r, bob, d_up.record, 0, 300).unwrap();
        r.ack_all(&d);
        assert_eq!(r.standing(&x), BTreeSet::from([bob]));
        r.delete_object(&x, &alice, 2).unwrap();
        assert!(r.is_retiring(&x));
        step_with_seed(&mut r, 2 + lag, [2; 32]);
        assert_eq!(r.object(&x).unwrap().owner, bob);
        assert_eq!(r.dependents_of(&x), vec![d]);
        assert!(r.object(&d).is_some());
        assert_eq!(r.tombstone(&x), None);
    }

    #[test]
    fn the_successor_is_drawn_from_the_seed_and_weighted_by_lifetime() {
        let (bob, carol, dave) = (addr(2), addr(3), addr(4));
        let build = || {
            let mut r = BudRegistry::with_full_custodians(4);
            let (content, x) = handover_base(&mut r, b"a base with three standing", 900);
            for (owner, salt, life) in [(bob, 11u8, 60u64), (carol, 12, 800)] {
                let up = derived(&near_copy(&content, salt), (&content, x));
                let key = up.record.commitment;
                placed(&mut r, owner, up.record, 0, life).unwrap();
                r.ack_all(&key);
            }
            r.bind_nft([0xD4; 32], dave, Some(dave), &x).unwrap();
            r.delete_object(&x, &addr(1), 1).unwrap();
            (r, x)
        };
        let (probe, x) = build();
        let draw_at = 1 + probe.params().placement.seed_lag_epochs;
        let expires = |owner: Address| {
            probe
                .dependents_of(&x)
                .iter()
                .filter_map(|d| probe.object(d))
                .filter(|o| o.owner == owner)
                .map(|o| o.expires_at.saturating_sub(draw_at))
                .max()
                .unwrap_or(0)
        };
        // Weights: the longest remaining lifetime of each account's
        // dependents, zero for one standing only by an NFT.
        let candidates = vec![(bob, expires(bob)), (carol, expires(carol)), (dave, 0)];
        assert!(expires(carol) > expires(bob) && expires(bob) > 0);
        let mut drawn = BTreeMap::new();
        for seed in 0..48u8 {
            let (mut r, x) = build();
            step_with_seed(&mut r, draw_at, [seed; 32]);
            let owner = r.object(&x).unwrap().owner;
            assert_eq!(
                Some(owner),
                select_successor(&[seed; 32], &x, &candidates),
                "the draw is the seed's"
            );
            *drawn.entry(owner).or_insert(0u32) += 1;
        }
        let count = |a: &Address| drawn.get(a).copied().unwrap_or(0);
        assert!(count(&carol) > count(&bob), "{drawn:?}");
        assert!(count(&bob) > count(&dave), "{drawn:?}");
    }

    #[test]
    fn a_handover_burns_the_deleters_nft_at_the_draw() {
        let mut r = BudRegistry::with_full_custodians(4);
        let lag = r.params().placement.seed_lag_epochs;
        let (alice, bob) = (addr(1), addr(2));
        let (_, x) = handover_base(&mut r, b"burned by its owner", 400);
        let (a_nft, b_nft) = ([0xA1; 32], [0xB1; 32]);
        r.bind_nft(a_nft, alice, Some(alice), &x).unwrap();
        r.bind_nft(b_nft, bob, Some(bob), &x).unwrap();
        assert_eq!(
            r.handover_fee(&x, &alice, Some(&a_nft)),
            r.params().fees.min_fee
        );
        assert_eq!(r.burn_reference(&a_nft, &alice, 4), Ok(false));
        assert!(r.is_burning(&a_nft));
        assert_eq!(
            r.nft_binding(&a_nft),
            Some((x, alice)),
            "burning until the draw"
        );
        assert!(r.take_nft_burns().is_empty());
        step_with_seed(&mut r, 4 + lag, [3; 32]);
        assert_eq!(r.take_nft_burns(), vec![(a_nft, alice)]);
        assert_eq!(r.nft_binding(&a_nft), None);
        assert!(!r.is_burning(&a_nft));
        assert_eq!(r.nft_binding(&b_nft), Some((x, bob)));
        assert_eq!(r.object(&x).unwrap().owner, bob);
    }

    #[test]
    fn binding_to_another_owners_public_object_pays_its_share() {
        use super::super::tx::{apply_with_validators_and_nft_owner, Applied, BudTx};
        let mut r = BudRegistry::with_full_custodians(4);
        let (alice, bob) = (addr(1), addr(2));
        let (_, x) = handover_base(&mut r, b"a public object bob refers to", 400);
        let bind = |r: &mut BudRegistry, who: Address, nft: NftId| {
            apply_with_validators_and_nft_owner(
                r,
                who,
                BudTx::BindNft { nft, object: x },
                (crate::core::transaction::DEFAULT_CHAIN_ID, 5),
                &BTreeMap::new(),
                Some(who),
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            )
        };
        // The owner's own reference is free.
        assert_eq!(r.reference_fee(&alice, &x, 5), Ok(0));
        assert_eq!(bind(&mut r, alice, [0xA1; 32]), Ok(Applied::Bound));
        // Another account pays its share of the object's physical bytes
        // over the references after its bind, for the remaining epochs.
        let obj = r.object(&x).unwrap().clone();
        let expected = super::super::fees::shared_public_reference_fee_epochs(
            obj.endowment.fee_record.user_physical_bytes,
            2,
            obj.expires_at - 5,
            &r.params().fee_schedule(),
        )
        .unwrap();
        assert!(expected > 0);
        assert_eq!(r.reference_fee(&bob, &x, 5), Ok(expected));
        assert_eq!(
            bind(&mut r, bob, [0xB1; 32]),
            Ok(Applied::BoundPaying(expected))
        );
        let after = r.object(&x).unwrap().endowment;
        assert_eq!(
            after.total_deposited - obj.endowment.total_deposited,
            expected,
            "the share goes to the object's endowment"
        );
        // A refused bind pays nothing and changes nothing.
        let root = r.state_root();
        assert!(bind(&mut r, bob, [0xB1; 32]).is_err());
        assert_eq!(r.state_root(), root);
    }

    /// An owner that gave its object up cannot sell the NFT the draw unbinds.
    #[test]
    fn the_nft_of_an_object_its_owner_gave_up_is_not_sold() {
        let mut r = BudRegistry::with_full_custodians(4);
        let (alice, bob, carol) = (addr(1), addr(2), addr(3));
        let (_, x) = handover_base(&mut r, b"given up, then offered for sale", 400);
        let (hers, his) = ([0xA1; 32], [0xB1; 32]);
        r.bind_nft(hers, alice, Some(alice), &x).unwrap();
        r.bind_nft(his, bob, Some(bob), &x).unwrap();
        r.delete_object(&x, &alice, 3).unwrap();
        assert!(matches!(
            r.transfer_nft_reference(&hers, &alice, &carol),
            Err(RegistryError::Retire(_))
        ));
        // One that stands on the object is anybody's to pass on, and its new
        // holder is the one the draw finds.
        r.transfer_nft_reference(&his, &bob, &carol).unwrap();
        for epoch in 4..=4 + r.params().placement.seed_lag_epochs {
            step_with_seed(&mut r, epoch, [7; 32]);
        }
        assert_eq!(r.object(&x).map(|o| o.owner), Some(carol));
        assert_eq!(r.nft_binding(&hers), None);
        assert_eq!(r.nft_binding(&his), Some((x, carol)));
    }

    /// The last foreign reference goes between the removal and its draw: what
    /// the owner built on the object still stands, so the object stays.
    #[test]
    fn a_handover_nobody_is_left_for_keeps_what_the_owner_built_on() {
        let mut r = BudRegistry::with_full_custodians(4);
        let lag = r.params().placement.seed_lag_epochs;
        let (alice, bob) = (addr(1), addr(2));
        let (content, x) = handover_base(&mut r, b"alice builds, bob only collects", 400);
        let d_up = derived(&near_copy(&content, 9), (&content, x));
        let d = d_up.record.commitment;
        placed(&mut r, alice, d_up.record, 0, 300).unwrap();
        r.ack_all(&d);
        let (hers, his) = ([0xA1; 32], [0xB1; 32]);
        r.bind_nft(hers, alice, Some(alice), &x).unwrap();
        r.bind_nft(his, bob, Some(bob), &x).unwrap();
        assert_eq!(r.burn_reference(&hers, &alice, 3), Ok(false));
        assert!(r.is_retiring(&x) && r.is_burning(&hers));
        assert_eq!(r.burn_reference(&his, &bob, 3), Ok(false));
        for epoch in 4..=4 + lag {
            step_with_seed(&mut r, epoch, [7; 32]);
        }
        assert_eq!(r.object(&x).map(|o| o.owner), Some(alice));
        assert_eq!(r.dependents_of(&x), vec![d]);
        assert!(!r.is_retiring(&x) && !r.is_burning(&hers));
        assert_eq!(r.nft_binding(&hers), Some((x, alice)));
        assert!(r.take_nft_burns().is_empty());
        // Asked for again, it is refused for what stands on it.
        assert_eq!(
            r.burn_reference(&hers, &alice, 9),
            Err(RegistryError::HasDependents)
        );
    }

    #[test]
    fn an_object_with_only_own_dependents_refuses_deletion() {
        let mut r = BudRegistry::with_full_custodians(4);
        let alice = addr(1);
        let (content, x) = handover_base(&mut r, b"alice builds on her own base", 400);
        let d_up = derived(&near_copy(&content, 9), (&content, x));
        let d = d_up.record.commitment;
        placed(&mut r, alice, d_up.record, 0, 300).unwrap();
        r.ack_all(&d);
        let nft = [0xA1; 32];
        r.bind_nft(nft, alice, Some(alice), &x).unwrap();
        assert!(r.standing(&x).is_empty());
        assert_eq!(r.removal(&x), Removal::HasOwnDependents);
        let root = r.state_root();
        assert_eq!(
            r.delete_object(&x, &alice, 3),
            Err(RegistryError::HasDependents)
        );
        assert_eq!(
            r.burn_reference(&nft, &alice, 3),
            Err(RegistryError::HasDependents)
        );
        assert_eq!(r.state_root(), root, "a refusal writes nothing");
        // Once her dependent is gone the base deletes.
        r.delete_object(&d, &alice, 4).unwrap();
        r.delete_object(&x, &alice, 4).unwrap();
        assert!(r.object(&x).is_none());
    }

    #[test]
    fn a_non_owner_unbinds_its_last_reference_without_deleting_the_object() {
        let mut r = BudRegistry::with_full_custodians(4);
        let bob = addr(2);
        let (_, x) = handover_base(&mut r, b"bob leaves alice's object", 400);
        let nft = [0xB1; 32];
        r.bind_nft(nft, bob, Some(bob), &x).unwrap();
        assert_eq!(r.refcount(&x), 1);
        assert_eq!(r.burn_reference(&nft, &bob, 3), Ok(false));
        assert_eq!(r.refcount(&x), 0);
        assert_eq!(r.nft_binding(&nft), None);
        let obj = r.object(&x).expect("the object stays");
        assert_eq!(obj.owner, addr(1));
        assert_eq!(r.tombstone(&x), None);
        assert!(!r.is_retiring(&x));
    }

    #[test]
    fn a_no_base_object_is_deleted_at_once_whatever_is_bound_to_it() {
        let mut r = BudRegistry::with_full_custodians(4);
        let (alice, bob) = (addr(1), addr(2));
        let mut up = upload(&fabric_content(b"a no-base object", 96));
        up.record.reference.no_base = true;
        let x = up.record.commitment;
        placed(&mut r, alice, up.record, 0, 400).unwrap();
        r.ack_all(&x);
        r.bind_nft([0xB1; 32], bob, Some(bob), &x).unwrap();
        assert!(r.standing(&x).is_empty());
        assert_eq!(r.removal(&x), Removal::Delete);
        assert_eq!(r.handover_fee(&x, &alice, None), 0);
        r.delete_object(&x, &alice, 3).unwrap();
        assert!(r.object(&x).is_none());
        assert_eq!(r.tombstone(&x), Some(3));
        assert_eq!(r.nft_binding(&[0xB1; 32]), None);
    }

    #[test]
    fn a_taken_down_base_serves_only_its_dependents_until_they_leave() {
        let mut r = BudRegistry::with_full_custodians(4);
        let lag = r.params().placement.seed_lag_epochs;
        let bob = addr(2);
        let (content, x) = handover_base(&mut r, b"a base governance takes down", 400);
        let digest = r.object(&x).unwrap().record.content_id.digest;
        assert_eq!(r.public_object(&digest), Some(x));
        let d_up = derived(&near_copy(&content, 4), (&content, x));
        let d = d_up.record.commitment;
        placed(&mut r, bob, d_up.record, 0, 300).unwrap();
        r.ack_all(&d);
        let (deleted, retiring) = r.takedown(&digest, 5);
        assert!(deleted.is_empty());
        assert_eq!(retiring, vec![x]);
        // Not read by its content id any more; kept for its dependent.
        assert_eq!(r.public_object(&digest), None);
        assert!(r.public_candidates(&digest).is_empty());
        assert!(r.object(&x).is_some());
        assert_eq!(r.dependents_of(&x), vec![d]);
        // No successor is drawn: the owner stays and it stays retiring.
        step_with_seed(&mut r, 5 + lag, [5; 32]);
        assert_eq!(r.object(&x).unwrap().owner, addr(1));
        assert!(r.is_retiring(&x));
        // The dependent leaves; the base goes with a takedown tombstone.
        r.delete_object(&d, &bob, 6 + lag).unwrap();
        assert!(r.object(&x).is_none());
        assert_eq!(
            r.tombstone_record(&x).map(|t| t.kind),
            Some(TombstoneKind::Takedown)
        );
    }
}
