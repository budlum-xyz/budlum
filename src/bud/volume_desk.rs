//! The volume desk: what a gateway keeps to share one segment among many
//! uploaders.
//!
//! A member comes in with a ticket and the running total its uploader
//! signed. It goes into the open volume of its class and expiry bucket; the
//! volume closes when it is full or its epoch ends, is coded away from the
//! chain actor, registered under the gateway's own key and delivered like
//! any upload. The desk also keeps the local index that finds a member by
//! its content digest, and redeems each ticket once with the last total it
//! holds.
//!
//! Nothing here is chain state. Members of a volume that is not registered
//! yet live in memory: a gateway that stops loses them, and
//! `bud_storageFindMember` then says that it does not know them.

use super::content_id::ContentId;
use super::pipeline::{prepare_volume, PreparedUpload, SpacePlan};
use super::placement::Durability;
use super::registry::{Address, BudRegistry, ObjectKey, TicketClaim, UploadTicket};
use super::tx::BudTx;
use super::view::{collect_symbols_full_then_mobile, NetworkSymbolSource};
use super::volume::{
    open_blocks, verify_member, BlockAt, GoneBits, MemberProof, MemberSet, OpenVolume,
    VolumeBuilder, VolumeError, ZstdBlocks, OBJECT_HEADER_ROOM, VOLUME_BLOCK_BYTES,
};
use crate::core::account::AccountState;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use std::sync::Arc;

/// Volumes kept open in memory for reads.
const CACHED_VOLUMES: usize = 4;
/// Volumes whose members the local index names.
const INDEXED_VOLUMES: usize = 4_096;
/// Members the local index names.
const INDEXED_MEMBERS: usize = 4_000_000;
/// Open and closing volumes held at once: about a segment of memory each.
const MAX_SHELVES: usize = 24;
/// Epochs the gateway waits for its registration before it sends another.
const RESEND_EPOCHS: u64 = 4;
/// A ticket nobody uses is redeemed after this long, so the rest of its
/// atoms go back to the uploader.
const TICKET_IDLE_SECS: u64 = 3_600;
/// A ticket is redeemed at the latest this long before its time runs out.
const TICKET_MARGIN_SECS: u64 = 6 * 3_600;

/// What a volume member costs its uploader: its part of a full volume's
/// price until its bucket ends, never less than the floor.
///
/// # Errors
///
/// A lifetime or a price that does not fit.
pub fn member_price(
    registry: &BudRegistry,
    class: Durability,
    len: u64,
    epoch: u64,
    lifetime_epochs: u64,
) -> Result<u64, String> {
    // The row at its widest beside the bytes themselves.
    const ROW_BYTES: u64 = 40;
    let end = registry
        .volume_end(epoch, lifetime_epochs)
        .map_err(|e| format!("{e:?}"))?;
    let full = registry.params().limits.volume_bytes;
    let price = registry
        .full_volume_fee(class, end.saturating_sub(epoch))
        .map_err(|e| format!("{e:?}"))?;
    let part = (u128::from(price) * u128::from(len.saturating_add(ROW_BYTES)))
        .div_ceil(u128::from(full.max(1)));
    Ok(u64::try_from(part)
        .map_err(|_| String::from("the price does not fit"))?
        .max(registry.params().fees.volume_member_min_fee))
}

/// The last total an uploader signed: atoms for members or bytes of
/// sessions, never both on one ticket.
#[derive(Debug, Clone)]
struct Signed {
    claim: TicketClaim,
    keys: Vec<u8>,
    signature: Vec<u8>,
    used_at: u64,
    close_sent: Option<u64>,
}

/// An open volume.
#[derive(Debug)]
struct Shelf {
    builder: VolumeBuilder,
    tickets: BTreeSet<[u8; 32]>,
    opened: u64,
}

/// A volume away for coding.
#[derive(Debug)]
struct Away {
    tickets: BTreeSet<[u8; 32]>,
    ends: u64,
}

/// A coded volume that waits for its registration.
#[derive(Debug)]
struct Closed {
    record: super::pipeline::ObjectRecord,
    set: MemberSet,
    tickets: BTreeSet<[u8; 32]>,
    ends: u64,
    sent: Option<u64>,
}

/// A volume of this gateway whose live members move to a new one.
#[derive(Debug)]
struct Moving {
    record: super::pipeline::ObjectRecord,
    set: MemberSet,
    leaves: Vec<[u8; 32]>,
    sent: Option<u64>,
    began: u64,
}

/// Leaves one compaction transaction shows: they fit it as JSON too.
const LEAVES_PER_TX: usize = 1_024;

/// A volume opened for reads.
///
/// Convenience: an open volume in the memory of `VolumeDesk`, which
/// `src/bud/rpc.rs` keeps.
#[derive(Debug)]
pub struct Cached {
    key: ObjectKey,
    volume: OpenVolume,
    /// The object's bytes: its header, then the volume.
    object: Vec<u8>,
}

/// One coding or indexing job for the worker, off the chain actor.
///
/// Convenience: what `VolumeWork` hands to `src/network/volume_duty.rs`.
#[derive(Debug)]
pub enum VolumeJob {
    /// Close and code a volume.
    Code {
        /// The job's number.
        id: u64,
        /// The volume.
        builder: Box<VolumeBuilder>,
        /// The space it is coded over.
        plan: SpacePlan,
    },
    /// Move the live members of a volume to a new one and code it.
    Compact {
        /// The old volume.
        old: Arc<Cached>,
        /// The members that are gone.
        gone: GoneBits,
        /// The new volume, empty.
        builder: Box<VolumeBuilder>,
        /// The space it is coded over.
        plan: SpacePlan,
    },
}

type Coded = Box<(PreparedUpload, MemberSet, Vec<u8>)>;

fn code(builder: VolumeBuilder, plan: SpacePlan) -> Result<Coded, String> {
    let built = builder.finish().map_err(|e| format!("{e:?}"))?;
    let upload = prepare_volume(&built.content, plan).map_err(|e| format!("{e:?}"))?;
    Ok(Box::new((upload, built.set, built.content)))
}

/// A finished [`VolumeJob`].
#[derive(Debug)]
pub enum VolumeDone {
    /// A coded volume.
    Coded {
        /// The job's number.
        id: u64,
        /// The object and its symbols, or why there is none.
        result: Result<Coded, String>,
    },
    /// The volume a compaction moves to.
    Compacted {
        /// The old volume.
        old: ObjectKey,
        /// Its leaves in table order.
        leaves: Vec<[u8; 32]>,
        /// The object and its symbols, or why there is none.
        result: Result<Coded, String>,
    },
}

impl VolumeJob {
    /// Do the work.
    #[must_use]
    pub fn run(self) -> VolumeDone {
        match self {
            Self::Code { id, builder, plan } => VolumeDone::Coded {
                id,
                result: code(*builder, plan),
            },
            Self::Compact {
                old,
                gone,
                mut builder,
                plan,
            } => VolumeDone::Compacted {
                old: old.key,
                leaves: old.volume.leaves().to_vec(),
                result: old
                    .volume
                    .compact_into(|i| gone.has(i), &mut builder)
                    .map_err(|e| format!("{e:?}"))
                    .and_then(|()| code(*builder, plan)),
            },
        }
    }
}

/// What the gateway's worker does next.
#[derive(Debug, Default)]
pub struct VolumeWork {
    /// A job to run.
    pub job: Option<VolumeJob>,
    /// A transaction to sign and send.
    pub send: Option<BudTx>,
}

/// A member as a gateway answers it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberAnswer {
    /// The volume.
    pub volume: ObjectKey,
    /// The member, and its path to the root the chain keeps.
    pub member: MemberProof,
    /// The codec of the coded blocks.
    pub codec: u16,
    /// The blocks it lies in.
    pub blocks: Vec<BlockAt>,
    /// Its first byte in those blocks once decoded.
    pub from: u32,
    /// The bytes of the object before the volume starts.
    pub header_len: u32,
    /// The object's symbol size.
    pub symbol_size: u16,
    /// The source symbols that cover the blocks, by ESI.
    #[serde(default)]
    pub symbols: Vec<(u32, Vec<u8>)>,
}

/// Why a member did not read.
///
/// Convenience: the refusal of `read_carried`, which
/// `src/bin/support/storage_members.rs` calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberReadError {
    /// The answer does not hang together.
    Shape,
    /// A source symbol is missing.
    Missing(u32),
    /// The row and path do not lead to the root the chain keeps.
    NotAMember,
    /// The bytes are not the member's.
    WrongBytes,
    /// A block did not open.
    Volume(VolumeError),
}

impl MemberAnswer {
    fn bytes(&self) -> Result<Range<u64>, MemberReadError> {
        let (first, last) = self
            .blocks
            .first()
            .zip(self.blocks.last())
            .ok_or(MemberReadError::Shape)?;
        let laid = self
            .blocks
            .iter()
            .zip(self.blocks.iter().skip(1))
            .all(|(a, b)| a.at.checked_add(u64::from(a.stored)) == Some(b.at));
        // A member lies in at most its own length of blocks and one more.
        let most = self.member.row.len as usize / VOLUME_BLOCK_BYTES + 2;
        if !laid || self.symbol_size == 0 || self.blocks.len() > most {
            return Err(MemberReadError::Shape);
        }
        if self
            .blocks
            .iter()
            .any(|b| b.stored as usize > VOLUME_BLOCK_BYTES)
        {
            return Err(MemberReadError::Shape);
        }
        let head = u64::from(self.header_len);
        let start = first.at.checked_add(head).ok_or(MemberReadError::Shape)?;
        let end = last
            .at
            .checked_add(u64::from(last.stored))
            .and_then(|e| e.checked_add(head))
            .ok_or(MemberReadError::Shape)?;
        Ok(start..end)
    }

    /// The ESIs of the source symbols that cover the member's blocks.
    ///
    /// # Errors
    ///
    /// [`MemberReadError::Shape`].
    ///
    /// Convenience: `src/tests/bud_volumes.rs` asks which symbols a member
    /// needs.
    pub(crate) fn source_esis(&self) -> Result<Range<u32>, MemberReadError> {
        let bytes = self.bytes()?;
        let size = u64::from(self.symbol_size);
        let esi = |v: u64| u32::try_from(v).map_err(|_| MemberReadError::Shape);
        Ok(esi(bytes.start / size)?..esi(bytes.end.div_ceil(size))?)
    }

    /// Read the member out of the symbols `fetch` hands over and hold it to
    /// `set`, the root the chain keeps for this volume. Neither the gateway
    /// nor whoever sent the symbols is trusted: a member that is not the one
    /// the root names does not read.
    ///
    /// # Errors
    ///
    /// [`MemberReadError`].
    pub fn read(
        &self,
        set: &MemberSet,
        mut fetch: impl FnMut(u32) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, MemberReadError> {
        if !verify_member(set, &self.member) {
            return Err(MemberReadError::NotAMember);
        }
        let bytes = self.bytes()?;
        let esis = self.source_esis()?;
        let size = usize::from(self.symbol_size);
        let mut joined = Vec::new();
        for esi in esis.clone() {
            let symbol = fetch(esi).ok_or(MemberReadError::Missing(esi))?;
            if symbol.len() != size {
                return Err(MemberReadError::Missing(esi));
            }
            joined.extend_from_slice(&symbol);
        }
        let skip = bytes.start - u64::from(esis.start) * size as u64;
        let at = usize::try_from(skip).map_err(|_| MemberReadError::Shape)?;
        let len = usize::try_from(bytes.end - bytes.start).map_err(|_| MemberReadError::Shape)?;
        let stored = joined.get(at..at + len).ok_or(MemberReadError::Shape)?;
        let from = self.from as usize;
        let content = open_blocks(
            self.codec,
            &self.blocks,
            stored,
            from..from.saturating_add(self.member.row.len as usize),
            &ZstdBlocks,
        )
        .map_err(MemberReadError::Volume)?;
        if ContentId::public(&content).digest != self.member.content {
            return Err(MemberReadError::WrongBytes);
        }
        Ok(content)
    }

    /// [`Self::read`] from the symbols the answer carries.
    ///
    /// # Errors
    ///
    /// As [`Self::read`].
    pub fn read_carried(&self, set: &MemberSet) -> Result<Vec<u8>, MemberReadError> {
        self.read(set, |esi| {
            self.symbols
                .iter()
                .find(|(e, _)| *e == esi)
                .map(|(_, s)| s.clone())
        })
    }

    /// [`Self::read`] when the source holders are gone: the whole object was
    /// rebuilt from other symbols.
    ///
    /// # Errors
    ///
    /// As [`Self::read`].
    #[cfg(test)]
    pub fn read_from_object(
        &self,
        set: &MemberSet,
        object: &[u8],
    ) -> Result<Vec<u8>, MemberReadError> {
        self.read(set, |esi| source_symbol(object, esi, self.symbol_size))
    }
}

/// Source symbol `esi` of a one-segment object: its bytes there, padded with
/// zeros at the end.
fn source_symbol(object: &[u8], esi: u32, size: u16) -> Option<Vec<u8>> {
    let size = usize::from(size);
    let start = (esi as usize).checked_mul(size)?;
    let bytes = object.get(start..object.len().min(start.checked_add(size)?))?;
    if bytes.is_empty() {
        return None;
    }
    let mut out = bytes.to_vec();
    out.resize(size, 0);
    Some(out)
}

/// A member taken in, for the uploader.
///
/// Convenience: what `take` returns; `src/bud/rpc.rs` answers with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberTaken {
    /// Its content digest: what finds it once its volume is registered.
    pub content: [u8; 32],
    /// What it cost.
    pub price: u64,
    /// The total now signed on the ticket.
    pub total: u64,
    /// The epoch it is stored until.
    pub ends: u64,
}

/// A member an uploader hands to the desk.
#[derive(Debug)]
pub struct MemberOffer<'a> {
    /// The ticket that pays.
    pub ticket: [u8; 32],
    /// Who may delete the member.
    pub owner: Address,
    /// Its bytes: open content.
    pub content: &'a [u8],
    /// How long it is stored at least.
    pub lifetime_epochs: u64,
    /// The new running total.
    pub total: u64,
    /// The uploader's policy keys.
    pub keys: Vec<u8>,
    /// Its signature over the total.
    pub signature: Vec<u8>,
}

/// The desk.
#[derive(Debug, Default)]
pub struct VolumeDesk {
    gateway: Option<Address>,
    open: BTreeMap<(Durability, u64), Shelf>,
    full: VecDeque<(Durability, u64, Shelf)>,
    away: BTreeMap<u64, Away>,
    closed: BTreeMap<ObjectKey, Closed>,
    moving: BTreeMap<ObjectKey, Moving>,
    /// Volumes tried for a compaction, with the epoch.
    tried: BTreeMap<ObjectKey, u64>,
    compacting: bool,
    jobs: u64,
    signed: BTreeMap<[u8; 32], Signed>,
    /// Tickets of upload sessions under way: not redeemed yet.
    held: BTreeSet<[u8; 32]>,
    found: BTreeMap<[u8; 32], (ObjectKey, u32)>,
    indexed: BTreeSet<ObjectKey>,
    cache: VecDeque<Arc<Cached>>,
}

impl VolumeDesk {
    /// The account the desk registers volumes with, once its worker runs.
    #[must_use]
    pub const fn gateway(&self) -> Option<Address> {
        self.gateway
    }

    /// The total signed on a ticket so far.
    #[must_use]
    pub fn signed_total(&self, ticket: &[u8; 32]) -> u64 {
        self.signed.get(ticket).map_or(0, |s| match s.claim {
            TicketClaim::Members(total) | TicketClaim::Bytes(total) => total,
        })
    }

    /// The tickets sessions and unregistered uploads still run on.
    pub fn hold(&mut self, tickets: BTreeSet<[u8; 32]>) {
        self.held = tickets;
    }

    /// The terms of ticket `id` for a session `account` opens with
    /// `declared_len` bytes and `lifetime_epochs`.
    ///
    /// # Errors
    ///
    /// Why the ticket does not cover the session.
    pub fn session_ticket(
        &self,
        registry: &BudRegistry,
        id: &[u8; 32],
        epoch: u64,
        (account, declared_len, lifetime_epochs): (&Address, u64, u64),
    ) -> Result<super::registry::TicketTerms, String> {
        let ticket = self.live_ticket(registry, id, epoch)?;
        if ticket.owner != *account {
            return Err(String::from("the ticket is another account's"));
        }
        if lifetime_epochs > ticket.terms.lifetime_epochs {
            return Err(String::from("the ticket is for a shorter lifetime"));
        }
        if self.pays_members(id) {
            return Err(String::from("the ticket pays for volume members"));
        }
        if self.signed_total(id).saturating_add(declared_len) > ticket.terms.max_bytes {
            return Err(String::from("the ticket is for fewer bytes"));
        }
        Ok(ticket.terms)
    }

    fn pays_members(&self, id: &[u8; 32]) -> bool {
        self.signed
            .get(id)
            .is_some_and(|s| matches!(s.claim, TicketClaim::Members(_)))
    }

    /// Take the uploader's signature over the bytes its sessions sent on
    /// `id` so far, before `fresh` more of them are kept.
    ///
    /// # Errors
    ///
    /// Why the total or the signature is refused.
    pub fn sign_bytes(
        &mut self,
        accounts: &AccountState,
        chain_id: u64,
        id: &[u8; 32],
        fresh: u64,
        total: u64,
        (keys, signature): (Vec<u8>, Vec<u8>),
    ) -> Result<(), String> {
        let registry = &accounts.bud;
        let ticket = *registry
            .ticket(id)
            .ok_or_else(|| String::from("no such ticket"))?;
        if self.pays_members(id) {
            return Err(String::from("the ticket pays for volume members"));
        }
        let due = self.signed_total(id).saturating_add(fresh);
        if total < due {
            return Err(format!("the signed total is below {due}"));
        }
        if total > ticket.terms.max_bytes {
            return Err(String::from("the ticket is for fewer bytes"));
        }
        let claim = TicketClaim::Bytes(total);
        crate::execution::executor::check_ticket_claim(
            accounts,
            chain_id,
            &ticket.terms.gateway,
            id,
            claim,
            &keys,
            &signature,
        )
        .map_err(|e| e.to_string())?;
        self.signed.insert(
            *id,
            Signed {
                claim,
                keys,
                signature,
                used_at: accounts.epoch_index,
                close_sent: None,
            },
        );
        Ok(())
    }

    fn live_ticket(
        &self,
        registry: &BudRegistry,
        id: &[u8; 32],
        epoch: u64,
    ) -> Result<UploadTicket, String> {
        let gateway = self
            .gateway
            .ok_or_else(|| String::from("this node takes no volume members"))?;
        let ticket = *registry
            .ticket(id)
            .ok_or_else(|| String::from("no such ticket"))?;
        if ticket.terms.gateway != gateway {
            return Err(String::from("the ticket names another gateway"));
        }
        let margin = registry.params().epochs_for(TICKET_MARGIN_SECS);
        if epoch.saturating_add(margin) >= ticket.ends
            || self.signed.get(id).is_some_and(|s| s.close_sent.is_some())
        {
            return Err(String::from("the ticket is closing: open another"));
        }
        Ok(ticket)
    }

    /// Take a member in. The signature is checked before anything is kept,
    /// and it covers this member's price: a member is never stored unpaid.
    ///
    /// # Errors
    ///
    /// Why the member, the ticket or the signature is refused.
    pub fn put(
        &mut self,
        accounts: &AccountState,
        chain_id: u64,
        offer: MemberOffer<'_>,
    ) -> Result<MemberTaken, String> {
        let registry = &accounts.bud;
        let epoch = accounts.epoch_index;
        if !registry.params().custody_rule_2_at(epoch) {
            return Err(String::from("volumes open with custody rule 2"));
        }
        let ticket = self.live_ticket(registry, &offer.ticket, epoch)?;
        if offer.lifetime_epochs > ticket.terms.lifetime_epochs {
            return Err(String::from("the ticket is for a shorter lifetime"));
        }
        if self
            .signed
            .get(&offer.ticket)
            .is_some_and(|s| matches!(s.claim, TicketClaim::Bytes(_)))
        {
            return Err(String::from("the ticket pays for upload sessions"));
        }
        let class = ticket.terms.class;
        let len = offer.content.len() as u64;
        let content = ContentId::public(offer.content);
        if registry.is_taken_down(&content.digest) {
            return Err(String::from("governance took this content down"));
        }
        accounts.marketplace.check_content_may_be_public(&content)?;
        let price = member_price(registry, class, len, epoch, offer.lifetime_epochs)?;
        let due = self.signed_total(&offer.ticket).saturating_add(price);
        if offer.total < due {
            return Err(format!("the signed total is below {due}"));
        }
        if offer.total > ticket.left {
            return Err(String::from("the ticket does not hold that much"));
        }
        crate::execution::executor::check_ticket_claim(
            accounts,
            chain_id,
            &ticket.terms.gateway,
            &offer.ticket,
            TicketClaim::Members(offer.total),
            &offer.keys,
            &offer.signature,
        )
        .map_err(|e| e.to_string())?;
        let ends = registry
            .volume_end(epoch, offer.lifetime_epochs)
            .map_err(|e| format!("{e:?}"))?;
        self.place(registry, (class, ends), &offer, epoch, ticket.terms.gateway)?;
        self.signed.insert(
            offer.ticket,
            Signed {
                claim: TicketClaim::Members(offer.total),
                keys: offer.keys,
                signature: offer.signature,
                used_at: epoch,
                close_sent: None,
            },
        );
        Ok(MemberTaken {
            content: content.digest,
            price,
            total: offer.total,
            ends,
        })
    }

    /// PARTIAL: allowed - a full shelf leaves `open` for `full`, where it
    /// waits for its job as every ended one does; nothing of it is lost when
    /// the offer that did not fit is refused.
    fn place(
        &mut self,
        registry: &BudRegistry,
        at: (Durability, u64),
        offer: &MemberOffer<'_>,
        epoch: u64,
        gateway: Address,
    ) -> Result<(), String> {
        let limits = registry.params().limits;
        for _ in 0..2 {
            if !self.open.contains_key(&at) {
                let held = self
                    .open
                    .len()
                    .saturating_add(self.full.len())
                    .saturating_add(self.away.len())
                    .saturating_add(self.closed.len());
                if held >= MAX_SHELVES {
                    return Err(String::from("the gateway is busy: try again later"));
                }
                self.open.insert(
                    at,
                    Shelf {
                        builder: VolumeBuilder::new(gateway, false, &limits, Box::new(ZstdBlocks)),
                        tickets: BTreeSet::new(),
                        opened: epoch,
                    },
                );
            }
            let Some(shelf) = self.open.get_mut(&at) else {
                break;
            };
            match shelf.builder.push(offer.owner, false, offer.content) {
                Ok(_) => {
                    shelf.tickets.insert(offer.ticket);
                    return Ok(());
                }
                Err(VolumeError::Full) if !shelf.builder.is_empty() => {
                    if let Some(shelf) = self.open.remove(&at) {
                        self.full.push_back((at.0, at.1, shelf));
                    }
                }
                Err(e) => return Err(format!("{e:?}")),
            }
        }
        Err(String::from("the member does not fit a volume"))
    }

    /// One round of the gateway's worker: `done` is what the last round's
    /// job gave. Returns at most one job and one transaction, and neither
    /// while the worker is not `free`.
    pub fn work<N: NetworkSymbolSource>(
        &mut self,
        accounts: &AccountState,
        gateway: Address,
        (done, free): (Option<VolumeDone>, bool),
        network: &N,
        deliver: impl FnOnce(PreparedUpload),
    ) -> VolumeWork {
        self.gateway = Some(gateway);
        let registry = &accounts.bud;
        let epoch = accounts.epoch_index;
        match done {
            Some(VolumeDone::Coded { id, result }) => self.coded(id, result, deliver),
            Some(VolumeDone::Compacted {
                old,
                leaves,
                result,
            }) => self.compacted(old, leaves, result, epoch, deliver),
            None => {}
        }
        let ended: Vec<(Durability, u64)> = self
            .open
            .iter()
            .filter(|(_, s)| s.opened < epoch)
            .map(|(at, _)| *at)
            .collect();
        for at in ended {
            if let Some(shelf) = self.open.remove(&at) {
                self.full.push_back((at.0, at.1, shelf));
            }
        }
        self.closed.retain(|key, c| {
            c.ends > epoch && registry.object(key).is_none_or(|e| e.record != c.record)
        });
        self.signed.retain(|id, _| registry.ticket(id).is_some());
        self.forget_dropped(registry);
        if !free {
            return VolumeWork::default();
        }
        VolumeWork {
            job: self
                .next_job(registry, epoch)
                .or_else(|| self.compaction_job(registry, gateway, epoch, network)),
            send: self
                .registration(registry, epoch)
                .or_else(|| self.compaction_step(registry, epoch))
                .or_else(|| self.redemption(registry, epoch)),
        }
    }

    fn next_job(&mut self, registry: &BudRegistry, epoch: u64) -> Option<VolumeJob> {
        if !self.away.is_empty() {
            return None;
        }
        let (class, ends, shelf) = self.full.pop_front()?;
        let plan =
            SpacePlan::of(&super::limits::Profile::P0, registry.params(), epoch, class).ok()?;
        self.jobs = self.jobs.wrapping_add(1);
        self.away.insert(
            self.jobs,
            Away {
                tickets: shelf.tickets,
                ends,
            },
        );
        Some(VolumeJob::Code {
            id: self.jobs,
            builder: Box::new(shelf.builder),
            plan,
        })
    }

    fn coded(
        &mut self,
        id: u64,
        result: Result<Coded, String>,
        deliver: impl FnOnce(PreparedUpload),
    ) {
        let Some(away) = self.away.remove(&id) else {
            return;
        };
        let (upload, set, content) = match result {
            Ok(coded) => *coded,
            Err(e) => {
                tracing::error!("a volume of members did not code: {e}");
                return;
            }
        };
        let key = upload.record.commitment;
        match OpenVolume::open(&content, &ZstdBlocks) {
            Ok(volume) => self.index(key, &volume),
            Err(e) => tracing::error!("a coded volume does not open: {e:?}"),
        }
        self.closed.insert(
            key,
            Closed {
                record: upload.record.clone(),
                set,
                tickets: away.tickets,
                ends: away.ends,
                sent: None,
            },
        );
        deliver(upload);
    }

    /// Pick one of the gateway's sparse volumes to compact.
    fn compaction_job<N: NetworkSymbolSource>(
        &mut self,
        registry: &BudRegistry,
        gateway: Address,
        epoch: u64,
        network: &N,
    ) -> Option<VolumeJob> {
        if self.compacting || !self.away.is_empty() {
            return None;
        }
        self.tried.retain(|key, _| registry.volume(key).is_some());
        let wait = registry.params().epochs_per_day();
        let (key, volume, class) = registry.volumes().find_map(|(key, v)| {
            let entry = registry.object(key)?;
            let due = entry.owner == gateway
                && entry.custody_confirmed
                && v.is_sparse()
                && v.live_members() > 0
                && !self.moving.contains_key(key)
                && registry.compaction(key).is_none()
                && self
                    .tried
                    .get(key)
                    .is_none_or(|at| at.saturating_add(wait) <= epoch)
                && entry.expires_at > epoch.saturating_add(wait);
            due.then(|| (*key, v.clone(), entry.record.class))
        })?;
        self.tried.insert(key, epoch);
        let old = self
            .opened(registry, &key, network)
            .inspect_err(|e| tracing::warn!("a sparse volume does not open: {e}"))
            .ok()?;
        let plan =
            SpacePlan::of(&super::limits::Profile::P0, registry.params(), epoch, class).ok()?;
        self.compacting = true;
        Some(VolumeJob::Compact {
            old,
            gone: volume.gone,
            builder: Box::new(VolumeBuilder::new(
                gateway,
                volume.set.own,
                &registry.params().limits,
                Box::new(ZstdBlocks),
            )),
            plan,
        })
    }

    fn compacted(
        &mut self,
        old: ObjectKey,
        leaves: Vec<[u8; 32]>,
        result: Result<Coded, String>,
        epoch: u64,
        deliver: impl FnOnce(PreparedUpload),
    ) {
        self.compacting = false;
        let (upload, set, content) = match result {
            Ok(coded) => *coded,
            Err(e) => {
                tracing::error!("a compacted volume did not code: {e}");
                return;
            }
        };
        if let Ok(volume) = OpenVolume::open(&content, &ZstdBlocks) {
            self.index(upload.record.commitment, &volume);
        }
        self.moving.insert(
            old,
            Moving {
                record: upload.record.clone(),
                set,
                leaves,
                sent: None,
                began: epoch,
            },
        );
        deliver(upload);
    }

    /// The next transaction of a compaction under way.
    fn compaction_step(&mut self, registry: &BudRegistry, epoch: u64) -> Option<BudTx> {
        let day = registry.params().epochs_per_day();
        self.moving.retain(|old, m| {
            let running = registry.compaction(old);
            registry.volume(old).is_some()
                && !running.is_some_and(|c| c.proven)
                // A member deleted meanwhile, or a refused fee: begin anew.
                && (running.is_some() || m.began.saturating_add(day) > epoch)
        });
        self.moving.iter_mut().find_map(|(old, m)| {
            let chunk = |from: usize| -> Vec<[u8; 32]> {
                m.leaves
                    .iter()
                    .skip(from)
                    .take(LEAVES_PER_TX)
                    .copied()
                    .collect()
            };
            if let Some(running) = registry.compaction(old) {
                // One a block: the next starts where the chain stands.
                let from = usize::try_from(running.shown()).ok()?;
                let leaves = chunk(from);
                return (!leaves.is_empty())
                    .then_some(BudTx::ContinueCompaction { old: *old, leaves });
            }
            if m.sent
                .is_some_and(|at| at.saturating_add(RESEND_EPOCHS) > epoch)
            {
                return None;
            }
            let owner = registry.object(old)?.owner;
            let fee = registry
                .compaction_fee(&owner, old, &m.record, &m.set, epoch)
                .ok()?;
            let leaves = chunk(0);
            m.sent = Some(epoch);
            Some(BudTx::CompactVolume {
                old: *old,
                record: m.record.clone(),
                members: m.set,
                leaves,
                max_fee: Some(super::fees::fee_bound(fee)),
            })
        })
    }

    fn registration(&mut self, registry: &BudRegistry, epoch: u64) -> Option<BudTx> {
        let closed = self.closed.values_mut().find(|c| {
            c.sent
                .is_none_or(|at| at.saturating_add(RESEND_EPOCHS) <= epoch)
        })?;
        let lifetime_epochs = closed.ends.saturating_sub(epoch);
        let fee = registry
            .volume_fee(&closed.record, closed.set.count, epoch, lifetime_epochs)
            .ok()?;
        closed.sent = Some(epoch);
        Some(BudTx::RegisterVolume {
            record: closed.record.clone(),
            members: closed.set,
            lifetime_epochs,
            gateway: None,
            max_fee: Some(super::fees::fee_bound(fee)),
        })
    }

    /// The next ticket to redeem: one nobody uses any more, or one whose
    /// time runs out, never while a member it paid for waits for its
    /// registration.
    fn redemption(&mut self, registry: &BudRegistry, epoch: u64) -> Option<BudTx> {
        let params = registry.params();
        let (idle, margin) = (
            params.epochs_for(TICKET_IDLE_SECS),
            params.epochs_for(TICKET_MARGIN_SECS),
        );
        let waiting: BTreeSet<[u8; 32]> = self
            .open
            .values()
            .map(|s| &s.tickets)
            .chain(self.full.iter().map(|(_, _, s)| &s.tickets))
            .chain(self.away.values().map(|a| &a.tickets))
            .chain(self.closed.values().map(|c| &c.tickets))
            .flatten()
            .chain(&self.held)
            .copied()
            .collect();
        let (id, signed) = self.signed.iter_mut().find(|(id, s)| {
            let ends = registry.ticket(id).map_or(0, |t| t.ends);
            let late = epoch.saturating_add(margin) >= ends;
            let unused = s.used_at.saturating_add(idle) <= epoch && !waiting.contains(*id);
            (late || unused)
                && s.close_sent
                    .is_none_or(|at| at.saturating_add(RESEND_EPOCHS) <= epoch)
        })?;
        signed.close_sent = Some(epoch);
        Some(BudTx::CloseUploadTicket {
            ticket: *id,
            claim: signed.claim,
            keys: signed.keys.clone(),
            signature: signed.signature.clone(),
        })
    }

    fn index(&mut self, key: ObjectKey, volume: &OpenVolume) {
        if self.indexed.len() >= INDEXED_VOLUMES
            || self.found.len().saturating_add(volume.digests.len()) > INDEXED_MEMBERS
            || !self.indexed.insert(key)
        {
            return;
        }
        for (i, digest) in (0u32..).zip(&volume.digests) {
            self.found.insert(*digest, (key, i));
        }
    }

    /// Volumes that left the chain leave the index.
    fn forget_dropped(&mut self, registry: &BudRegistry) {
        let gone: Vec<ObjectKey> = self
            .indexed
            .iter()
            .filter(|k| {
                registry.volume(k).is_none()
                    && !self.closed.contains_key(*k)
                    && !self.moving.values().any(|m| m.record.commitment == **k)
            })
            .copied()
            .collect();
        if gone.is_empty() {
            return;
        }
        for key in &gone {
            self.indexed.remove(key);
        }
        self.found.retain(|_, (key, _)| !gone.contains(key));
        self.cache.retain(|c| !gone.contains(&c.key));
    }

    fn opened<N: NetworkSymbolSource>(
        &mut self,
        registry: &BudRegistry,
        key: &ObjectKey,
        network: &N,
    ) -> Result<Arc<Cached>, String> {
        if let Some(at) = self.cache.iter().position(|c| c.key == *key) {
            if let Some(hit) = self.cache.remove(at) {
                self.cache.push_front(Arc::clone(&hit));
                return Ok(hit);
            }
        }
        let set = registry
            .volume(key)
            .map(|v| v.set)
            .ok_or_else(|| String::from("no such volume"))?;
        let owner = registry
            .object(key)
            .map(|e| e.owner)
            .ok_or_else(|| String::from("no such volume"))?;
        let (record, symbols) = collect_symbols_full_then_mobile(
            registry,
            key,
            network,
            super::view::MAX_WHOLE_READ_BYTES,
        )
        .map_err(|e| format!("{e:?}"))?;
        let content =
            super::pipeline::view_public(&record, symbols).map_err(|e| format!("{e:?}"))?;
        let volume = OpenVolume::open_checked(&content, &set, &owner, &ZstdBlocks)
            .map_err(|e| format!("{e:?}"))?;
        let object =
            super::bof1::Object::public_coded(super::bof1::CODEC_RAW, content.clone(), &content)
                .and_then(|o| o.encode())
                .map_err(|e| format!("{e:?}"))?;
        self.index(*key, &volume);
        let cached = Arc::new(Cached {
            key: *key,
            volume,
            object,
        });
        self.cache.push_front(Arc::clone(&cached));
        self.cache.truncate(CACHED_VOLUMES);
        Ok(cached)
    }

    /// The member at `index` of `key` with the source symbols that cover it.
    ///
    /// # Errors
    ///
    /// A member that is deleted, taken down or unknown, and a volume this
    /// node holds too few symbols of.
    pub fn member<N: NetworkSymbolSource>(
        &mut self,
        registry: &BudRegistry,
        key: &ObjectKey,
        index: u32,
        network: &N,
    ) -> Result<MemberAnswer, String> {
        let volume = registry
            .volume(key)
            .ok_or_else(|| String::from("no such volume"))?;
        if index >= volume.set.count || volume.gone.has(index) {
            return Err(String::from("no such member"));
        }
        let cached = self.opened(registry, key, network)?;
        let member = cached
            .volume
            .proof(index)
            .ok_or_else(|| String::from("no such member"))?;
        registry
            .check_member(key, &member)
            .map_err(|e| format!("{e:?}"))?;
        let (blocks, range) = cached
            .volume
            .index
            .locate(index)
            .map_err(|e| format!("{e:?}"))?;
        let content_len = registry.object(key).map_or(0, |e| e.record.content_id.len);
        let header = (cached.object.len() as u64).saturating_sub(content_len);
        let mut answer = MemberAnswer {
            volume: *key,
            member,
            codec: cached.volume.index.codec,
            blocks: blocks.to_vec(),
            from: u32::try_from(range.start).map_err(|_| String::from("the member's place"))?,
            header_len: u32::try_from(header.min(OBJECT_HEADER_ROOM))
                .map_err(|_| String::from("the header"))?,
            symbol_size: super::limits::Profile::P0.symbol_size,
            symbols: Vec::new(),
        };
        if let Some(e) = registry.object(key) {
            answer.symbol_size = e.record.profile.symbol_size;
        }
        for esi in answer.source_esis().map_err(|e| format!("{e:?}"))? {
            let symbol = source_symbol(&cached.object, esi, answer.symbol_size)
                .ok_or_else(|| String::from("the member's symbols"))?;
            answer.symbols.push((esi, symbol));
        }
        Ok(answer)
    }

    /// Where the member with this content digest stands now. The answer is
    /// the caller's to check: it reads the member and holds it to the chain.
    #[must_use]
    pub fn find(&self, content: &[u8; 32]) -> Option<(ObjectKey, u32)> {
        self.found.get(content).copied()
    }

    /// Whether the volume `key` waits for its registration here.
    #[must_use]
    pub fn is_waiting(&self, key: &ObjectKey) -> bool {
        self.closed.contains_key(key)
    }
}
