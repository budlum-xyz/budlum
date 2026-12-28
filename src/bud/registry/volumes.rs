//! Volumes in the registry: a public object that carries many small ones.
//!
//! The chain keeps the member set (root, count, bytes) and one bit a member.
//! Nothing else about a member is state until somebody proves it: a deletion
//! burns the bit, an NFT keeps the member's digest and place.
//!
//! A compaction moves the live members of a volume to a new one. The owner
//! shows the leaves of the old volume in order; the chain folds them into the
//! old root, and those whose bit is not burnt into the new one. Both roots
//! have to come out right, so no live member is left behind and none is
//! changed, whatever the owner claims. A deletion that lands meanwhile burns
//! the member in both.

use super::*;
use crate::bud::volume::{
    bucket_end, verify_member, Frontier, GoneBits, MemberProof, MemberSet, MAX_VOLUME_MEMBERS,
};

const BOOK_TAG: &[u8] = b"BDLM_BUD_VOLUME_BOOK_V1";
/// Seconds an owner has to show every leaf of a compaction.
const COMPACTION_SECS: u64 = 24 * 60 * 60;

/// A volume as the chain keeps it, beside its object.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VolumeEntry {
    /// The members.
    pub set: MemberSet,
    /// A bit for each deleted member.
    pub gone: GoneBits,
    /// The bytes of the members still there.
    pub live_bytes: u64,
}

impl VolumeEntry {
    /// Members still there.
    #[must_use]
    pub fn live_members(&self) -> u32 {
        self.set.count.saturating_sub(self.gone.count())
    }

    /// Whether less than half of the member bytes are live.
    #[must_use]
    pub const fn is_sparse(&self) -> bool {
        self.live_bytes < self.set.bytes.div_ceil(2)
    }
}

/// The member an NFT is bound to.
///
/// Convenience: what `bound_members` lists; `src/bud/rpc.rs` serves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BoundMember {
    /// The volume it stands in now.
    pub volume: ObjectKey,
    /// Its place there.
    pub index: u32,
    /// Its digest.
    pub content: [u8; 32],
    /// Its length in bytes.
    pub len: u32,
    /// Who holds the NFT: while it stands, only the holder deletes the
    /// member.
    pub holder: Address,
}

/// A compaction on its way.
///
/// Convenience: what `compaction` returns; `src/bud/volume_desk.rs` reads it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Compaction {
    /// The volume the live members move to.
    pub new: ObjectKey,
    /// Epoch after which it is dropped if the leaves are not all shown.
    pub deadline: u64,
    /// The members gone when it began: they have no place in the new volume.
    left: GoneBits,
    /// The old volume's tree so far.
    old_tree: Frontier,
    /// The new volume's tree so far.
    new_tree: Frontier,
    /// Both roots came out right.
    pub proven: bool,
}

/// What the chain keeps for volumes, outer codes and upload tickets.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VolumeBook {
    #[serde(with = "crate::core::map_keys")]
    pub(super) volumes: BTreeMap<ObjectKey, VolumeEntry>,
    #[serde(with = "crate::core::map_keys")]
    pub(super) bound: BTreeMap<NftId, BoundMember>,
    #[serde(with = "crate::core::map_keys")]
    pub(super) compactions: BTreeMap<ObjectKey, Compaction>,
    /// The parity object of each data object that has one.
    #[serde(with = "crate::core::map_keys")]
    pub(super) outers: BTreeMap<ObjectKey, super::outer::OuterEntry>,
    /// The same pairs by parity object.
    #[serde(with = "crate::core::map_keys")]
    pub(super) outer_of: BTreeMap<ObjectKey, ObjectKey>,
    #[serde(with = "crate::core::map_keys")]
    pub(super) tickets: BTreeMap<[u8; 32], super::tickets::UploadTicket>,
    /// Tickets that ended with atoms left, for the epoch step to give back.
    pub(super) refunds: Vec<super::tickets::TicketRefund>,
}

impl VolumeBook {
    pub(super) fn digest(&self) -> [u8; 32] {
        let mut acc = hash_fields_bytes(&[BOOK_TAG]);
        let mut fold = |fields: &[&[u8]]| {
            let mut all: Vec<&[u8]> = vec![BOOK_TAG, &acc];
            all.extend_from_slice(fields);
            acc = hash_fields_bytes(&all);
        };
        for (key, v) in &self.volumes {
            fold(&[
                b"volume",
                key,
                &v.set.root,
                &v.set.count.to_le_bytes(),
                &v.set.bytes.to_le_bytes(),
                &[u8::from(v.set.own)],
                v.gone.bytes(),
                &v.live_bytes.to_le_bytes(),
            ]);
        }
        for (nft, b) in &self.bound {
            fold(&[
                b"bound",
                nft,
                &b.volume,
                &b.index.to_le_bytes(),
                &b.content,
                &b.len.to_le_bytes(),
                &b.holder,
            ]);
        }
        for (old, c) in &self.compactions {
            fold(&[
                b"compaction",
                old,
                &c.new,
                &c.deadline.to_le_bytes(),
                c.left.bytes(),
                &c.old_tree.encoded(),
                &c.new_tree.encoded(),
                &[u8::from(c.proven)],
            ]);
        }
        for (data, o) in &self.outers {
            fold(&[b"outer", data, &o.object, &[o.parity]]);
        }
        for (id, t) in &self.tickets {
            fold(&[b"ticket", id, &t.encoded()]);
        }
        for r in &self.refunds {
            fold(&[b"refund", &r.ticket, &r.owner, &r.atoms.to_le_bytes()]);
        }
        acc
    }
}

impl Compaction {
    /// How many leaves of the old volume were shown so far.
    #[must_use]
    pub const fn shown(&self) -> u64 {
        self.old_tree.count()
    }
}

impl BudRegistry {
    /// The volume at `key`.
    #[must_use]
    pub fn volume(&self, key: &ObjectKey) -> Option<&VolumeEntry> {
        self.shelf.volumes.get(key)
    }

    /// Every volume, for a gateway that keeps their members' index.
    pub fn volumes(&self) -> impl Iterator<Item = (&ObjectKey, &VolumeEntry)> {
        self.shelf.volumes.iter()
    }

    /// Every member an NFT is bound to.
    pub fn bound_members(&self) -> impl Iterator<Item = (&NftId, &BoundMember)> {
        self.shelf.bound.iter()
    }

    /// The member `nft` is bound to.
    #[cfg(test)]
    #[must_use]
    pub fn nft_member(&self, nft: &NftId) -> Option<&BoundMember> {
        self.shelf.bound.get(nft)
    }

    /// The compaction of `old`, while it runs.
    #[must_use]
    pub fn compaction(&self, old: &ObjectKey) -> Option<&Compaction> {
        self.shelf.compactions.get(old)
    }

    /// The epoch a volume registered at `epoch` for `lifetime_epochs` ends
    /// in: the end of its members' expiry bucket.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadLifetime`] or [`RegistryError::LifetimeOverflow`].
    pub fn volume_end(&self, epoch: u64, lifetime_epochs: u64) -> Result<u64, RegistryError> {
        if lifetime_epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        let asked = epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        Ok(bucket_end(asked, self.params.epochs_per_day()))
    }

    /// What a volume costs: its placed bytes until its bucket ends, or the
    /// floor of its members when that is more. The bit each member keeps in
    /// the state is what the floor prices.
    ///
    /// # Errors
    ///
    /// As [`Self::volume_end`], and [`RegistryError::FeeOverflow`].
    pub fn volume_fee(
        &self,
        record: &ObjectRecord,
        members: u32,
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<u64, RegistryError> {
        let end = self.volume_end(epoch, lifetime_epochs)?;
        self.volume_fee_until(record, members, end.saturating_sub(epoch))
    }

    /// What a full volume of `class` costs for `epochs`: what its members
    /// share.
    ///
    /// # Errors
    ///
    /// [`RegistryError::FeeOverflow`].
    pub fn full_volume_fee(&self, class: Durability, epochs: u64) -> Result<u64, RegistryError> {
        self.placed_fee(self.params.limits.volume_bytes, class, epochs)
    }

    /// What a volume of `object_len` bytes and `members` costs when it is
    /// registered at `epoch` for `lifetime_epochs`: [`Self::volume_fee`]
    /// before there is a record.
    ///
    /// # Errors
    ///
    /// As [`Self::volume_fee`].
    pub fn planned_volume_fee(
        &self,
        (object_len, members): (u64, u32),
        class: Durability,
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<u64, RegistryError> {
        let end = self.volume_end(epoch, lifetime_epochs)?;
        let placed = self.placed_fee(object_len, class, end.saturating_sub(epoch))?;
        Ok(placed.max(self.member_floor(members)?))
    }

    fn member_floor(&self, members: u32) -> Result<u64, RegistryError> {
        u64::from(members)
            .checked_mul(self.params.fees.volume_member_min_fee)
            .ok_or(RegistryError::FeeOverflow)
    }

    fn placed_fee(
        &self,
        object_len: u64,
        class: Durability,
        epochs: u64,
    ) -> Result<u64, RegistryError> {
        let placed = FeeRecord::from_layout(
            object_len,
            &super::super::limits::Profile::P0,
            Some(&self.uneven_for(class)),
        );
        storage_fee_for_epochs(placed.user_physical_bytes, epochs, &self.fees_now())
            .map_err(fee_error)
    }

    fn volume_fee_until(
        &self,
        record: &ObjectRecord,
        members: u32,
        epochs: u64,
    ) -> Result<u64, RegistryError> {
        let placed = storage_fee_for_epochs(
            self.billed(record).user_physical_bytes,
            epochs,
            &self.fees_now(),
        )
        .map_err(fee_error)?;
        Ok(placed.max(self.member_floor(members)?))
    }

    /// Refuse a record or a member set no volume can have.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] naming what is wrong.
    pub fn check_volume(
        &self,
        record: &ObjectRecord,
        set: &MemberSet,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        if !self.params.custody_rule_2_at(epoch) {
            return Err(RegistryError::BadPlacement(
                "volumes open with custody rule 2",
            ));
        }
        check_record(record, &self.params, epoch)?;
        if record.content_id.kind != ContentIdKind::Public
            || record.codec != super::super::bof1::CODEC_RAW
            || record.reference != super::super::reference::ReferenceFields::default()
        {
            return Err(RegistryError::BadRecord(
                "a volume is a raw public object that stands alone",
            ));
        }
        let limits = &self.params.limits;
        if record.object_len > limits.volume_bytes
            || record.object_len > record.profile.segment_bytes()
        {
            return Err(RegistryError::BadRecord("a volume is at most one segment"));
        }
        let count = u64::from(set.count);
        if count == 0
            || count > MAX_VOLUME_MEMBERS
            || set.bytes < count
            || set.bytes > count.saturating_mul(limits.volume_member_max_bytes)
        {
            return Err(RegistryError::BadRecord("a volume's member count or bytes"));
        }
        if self.takedowns.contains(&record.content_id.digest) {
            return Err(RegistryError::TakenDown);
        }
        self.check_holders()
    }

    /// The key a volume of `owner` stands under: its commitment, or the
    /// owner's own key when somebody else registered the same bytes.
    fn volume_key(
        &self,
        owner: &Address,
        record: &ObjectRecord,
    ) -> Result<ObjectKey, RegistryError> {
        let raw = record.commitment;
        let key = match self.objects.get(&raw) {
            Some(held) if held.owner != *owner => Self::claimant_scoped_key(&raw, owner),
            _ => raw,
        };
        if self.objects.contains_key(&key) {
            return Err(RegistryError::BadRecord("the volume is registered"));
        }
        if self.replacements.contains_key(&key) {
            return Err(RegistryError::BadRecord("commitment was already replaced"));
        }
        if self.is_taken_down_key(&key) || self.is_taken_down_key(&raw) {
            return Err(RegistryError::Tombstoned);
        }
        Ok(key)
    }

    fn insert_volume(
        &mut self,
        owner: Address,
        record: ObjectRecord,
        set: MemberSet,
        epoch: u64,
        expires_at: u64,
    ) -> Result<ObjectKey, RegistryError> {
        self.check_volume(&record, &set, epoch)?;
        let key = self.volume_key(&owner, &record)?;
        let fee = self.volume_fee_until(&record, set.count, expires_at.saturating_sub(epoch))?;
        let fee_record = self.billed(&record);
        let endowment = ObjectEndowment::new(fee_record, self.split_fee(fee));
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
        self.shelf.volumes.insert(
            key,
            VolumeEntry {
                set,
                gone: GoneBits::new(),
                live_bytes: set.bytes,
            },
        );
        Ok(key)
    }

    /// `RegisterVolume`: one record for every member.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] for a record, a set or a lifetime that is refused;
    /// nothing changes.
    pub fn register_volume(
        &mut self,
        owner: Address,
        record: ObjectRecord,
        set: MemberSet,
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<Registered, RegistryError> {
        let end = self.volume_end(epoch, lifetime_epochs)?;
        self.insert_volume(owner, record, set, epoch, end)
            .map(Registered::New)
    }

    /// Hold `member` to the volume at `key`: the path leads to its root, and
    /// the member is still there.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`], [`RegistryError::BadProof`],
    /// [`RegistryError::TakenDown`] or [`RegistryError::Tombstoned`] for a
    /// deleted member.
    pub fn check_member(&self, key: &ObjectKey, member: &MemberProof) -> Result<(), RegistryError> {
        let volume = self.volume(key).ok_or(RegistryError::UnknownObject)?;
        if !verify_member(&volume.set, member) {
            return Err(RegistryError::BadProof);
        }
        let own = self
            .objects
            .get(key)
            .is_some_and(|e| e.owner == member.row.owner);
        if (volume.set.own && !own) || (member.row.is_sealed() && !volume.set.own) {
            return Err(RegistryError::BadRecord(
                "a sealed member stands in its owner's own volume",
            ));
        }
        if volume.gone.has(member.index) {
            return Err(RegistryError::Tombstoned);
        }
        if self.takedowns.contains(&member.content) {
            return Err(RegistryError::TakenDown);
        }
        Ok(())
    }

    fn burn_member(&mut self, key: &ObjectKey, index: u32, len: u64) -> bool {
        let Some(volume) = self.shelf.volumes.get_mut(key) else {
            return false;
        };
        if !volume.gone.burn(index) {
            return false;
        }
        volume.live_bytes = volume.live_bytes.saturating_sub(len);
        true
    }

    /// `DeleteMember`, signed by the member's owner, or by the holder of the
    /// NFT bound to it: its bit burns, it is no
    /// longer served, and an NFT bound to it is bound to nothing. In a
    /// volume being compacted the member goes from both.
    ///
    /// # Errors
    ///
    /// As [`Self::check_member`], and [`RegistryError::NotAuthorized`].
    pub fn delete_member(
        &mut self,
        key: &ObjectKey,
        signer: &Address,
        member: &MemberProof,
    ) -> Result<(), RegistryError> {
        match self.check_member(key, member) {
            // Taken down content is still its owner's to delete.
            Ok(()) | Err(RegistryError::TakenDown) => {}
            Err(e) => return Err(e),
        }
        let holder = self
            .shelf
            .bound
            .values()
            .find(|b| b.volume == *key && b.index == member.index)
            .map_or(member.row.owner, |b| b.holder);
        if holder != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        self.erase_member(key, member.index, u64::from(member.row.len));
        Ok(())
    }

    fn erase_member(&mut self, key: &ObjectKey, index: u32, len: u64) {
        self.burn_member(key, index, len);
        if let Some((new, place)) = self.place_after(key, index) {
            self.burn_member(&new, place, len);
        }
        self.shelf
            .bound
            .retain(|_, b| b.volume != *key || b.index != index);
    }

    /// Where the member at `index` of `old` stands in the volume it is being
    /// compacted into.
    fn place_after(&self, old: &ObjectKey, index: u32) -> Option<(ObjectKey, u32)> {
        let c = self.shelf.compactions.get(old)?;
        (!c.left.has(index)).then(|| (c.new, index.saturating_sub(c.left.before(index))))
    }

    /// Whether the owner may delete the volume as a whole: it holds nobody
    /// else's member, or none at all any more.
    pub(super) fn refuse_shared_volume(&self, key: &ObjectKey) -> Result<(), RegistryError> {
        match self.shelf.volumes.get(key) {
            Some(v) if !v.set.own && v.live_members() > 0 => Err(RegistryError::BadRecord(
                "the volume holds other owners' members",
            )),
            _ => Ok(()),
        }
    }

    /// Bind `nft` to a member. Signed by the NFT's owner, who is the
    /// member's owner as well. An NFT bound to a member with the same
    /// content moves: that is how it follows a member stored again.
    ///
    /// # Errors
    ///
    /// As [`Self::check_member`], [`RegistryError::NotAuthorized`] or
    /// [`RegistryError::NftAlreadyBound`].
    pub fn bind_member_nft(
        &mut self,
        nft: NftId,
        holder: Address,
        nft_owner: Option<Address>,
        key: &ObjectKey,
        member: &MemberProof,
    ) -> Result<(), RegistryError> {
        if nft_owner != Some(holder) {
            return Err(RegistryError::NotAuthorized);
        }
        self.check_member_bind(nft, holder, key, member)?;
        self.shelf.bound.insert(
            nft,
            BoundMember {
                volume: *key,
                index: member.index,
                content: member.content,
                len: member.row.len,
                holder,
            },
        );
        Ok(())
    }

    /// Whether `holder` may bind `nft` to the member.
    ///
    /// # Errors
    ///
    /// As [`Self::bind_member_nft`].
    pub fn check_member_bind(
        &self,
        nft: NftId,
        holder: Address,
        key: &ObjectKey,
        member: &MemberProof,
    ) -> Result<(), RegistryError> {
        if member.row.owner != holder {
            return Err(RegistryError::NotAuthorized);
        }
        if self.party_nfts.contains_key(&nft) {
            return Err(RegistryError::PartyBound);
        }
        let taken = self
            .shelf
            .bound
            .iter()
            .any(|(n, b)| *n != nft && b.volume == *key && b.index == member.index);
        let other = self
            .shelf
            .bound
            .get(&nft)
            .is_some_and(|b| b.content != member.content);
        if self.nfts.contains_key(&nft) || taken || other {
            return Err(RegistryError::NftAlreadyBound);
        }
        self.check_member(key, member)
    }

    /// The NFT moved to `to`: so does the say over the member it is bound
    /// to.
    pub fn move_member_nft(&mut self, nft: &NftId, to: Address) {
        if let Some(b) = self.shelf.bound.get_mut(nft) {
            b.holder = to;
        }
    }

    /// The NFT burned: the member it is bound to goes with it, as an object
    /// goes with its last NFT. False when it is bound to no member.
    pub fn burn_member_nft(&mut self, nft: &NftId) -> bool {
        let Some(b) = self.shelf.bound.remove(nft) else {
            return false;
        };
        self.erase_member(&b.volume, b.index, u64::from(b.len));
        true
    }

    /// `CompactVolume`: register the volume the live members of `old` move
    /// to and show the first of its leaves. It ends when `old` does.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] unless `owner` owns `old`, less than half of it is
    /// live, and `set` counts exactly what is; nothing changes.
    pub fn compact_volume(
        &mut self,
        owner: Address,
        old: &ObjectKey,
        record: ObjectRecord,
        set: MemberSet,
        leaves: &[[u8; 32]],
        epoch: u64,
    ) -> Result<Registered, RegistryError> {
        let end = self.check_compaction(&owner, old, &record, &set, epoch)?;
        let left = self
            .volume(old)
            .map(|v| v.gone.clone())
            .ok_or(RegistryError::UnknownObject)?;
        let mut next = Compaction {
            new: record.commitment,
            deadline: epoch.saturating_add(self.params.epochs_for(COMPACTION_SECS)),
            left,
            old_tree: Frontier::default(),
            new_tree: Frontier::default(),
            proven: false,
        };
        self.show_leaves(old, &mut next, &set, leaves)?;
        next.new = self.insert_volume(owner, record, set, epoch, end)?;
        let new = next.new;
        self.shelf.compactions.insert(*old, next);
        Ok(Registered::New(new))
    }

    fn check_compaction(
        &self,
        owner: &Address,
        old: &ObjectKey,
        record: &ObjectRecord,
        set: &MemberSet,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        let entry = self.objects.get(old).ok_or(RegistryError::UnknownObject)?;
        let volume = self.volume(old).ok_or(RegistryError::UnknownObject)?;
        if entry.owner != *owner {
            return Err(RegistryError::NotAuthorized);
        }
        if self.shelf.compactions.contains_key(old)
            || self.shelf.compactions.values().any(|c| c.new == *old)
        {
            return Err(RegistryError::BadRecord("the volume is being compacted"));
        }
        if !volume.is_sparse() {
            return Err(RegistryError::BadRecord(
                "half of the volume's bytes are live",
            ));
        }
        if set.own != volume.set.own
            || set.count != volume.live_members()
            || set.bytes != volume.live_bytes
            || record.class != entry.record.class
        {
            return Err(RegistryError::BadRecord(
                "a compaction holds the live members, all of them and as they were",
            ));
        }
        if entry.expires_at <= epoch {
            return Err(RegistryError::BadLifetime);
        }
        Ok(entry.expires_at)
    }

    /// What compacting `old` into `record` costs: the new volume until the
    /// old one ends. What the old one did not spend comes back when it goes.
    ///
    /// # Errors
    ///
    /// As [`Self::compact_volume`].
    pub fn compaction_fee(
        &self,
        owner: &Address,
        old: &ObjectKey,
        record: &ObjectRecord,
        set: &MemberSet,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        let end = self.check_compaction(owner, old, record, set, epoch)?;
        self.volume_fee_until(record, set.count, end.saturating_sub(epoch))
    }

    /// `ContinueCompaction`: show the next leaves of `old`.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] for a compaction that does not run, another signer
    /// or leaves that do not lead to both roots; nothing changes.
    pub fn continue_compaction(
        &mut self,
        owner: &Address,
        old: &ObjectKey,
        leaves: &[[u8; 32]],
    ) -> Result<(), RegistryError> {
        if self.objects.get(old).is_none_or(|e| e.owner != *owner) {
            return Err(RegistryError::NotAuthorized);
        }
        let mut next = self
            .shelf
            .compactions
            .get(old)
            .filter(|c| !c.proven)
            .cloned()
            .ok_or(RegistryError::BadRecord("no compaction waits for leaves"))?;
        let set = self
            .volume(&next.new)
            .map(|v| v.set)
            .ok_or(RegistryError::UnknownObject)?;
        self.show_leaves(old, &mut next, &set, leaves)?;
        self.shelf.compactions.insert(*old, next);
        Ok(())
    }

    /// Fold `leaves` into both trees of `c`, and hold both roots to the
    /// chain's once the old volume's last leaf is in.
    fn show_leaves(
        &self,
        old: &ObjectKey,
        c: &mut Compaction,
        new: &MemberSet,
        leaves: &[[u8; 32]],
    ) -> Result<(), RegistryError> {
        let volume = self.volume(old).ok_or(RegistryError::UnknownObject)?;
        let count = u64::from(volume.set.count);
        if leaves.is_empty() || c.old_tree.count().saturating_add(leaves.len() as u64) > count {
            return Err(RegistryError::BadProof);
        }
        for leaf in leaves {
            let index = u32::try_from(c.old_tree.count()).map_err(|_| RegistryError::BadProof)?;
            c.old_tree.push(*leaf);
            if !c.left.has(index) {
                c.new_tree.push(*leaf);
            }
        }
        if c.old_tree.count() < count {
            return Ok(());
        }
        if c.old_tree.root(volume.set.bytes, volume.set.own) != volume.set.root
            || c.new_tree.count() != u64::from(new.count)
            || c.new_tree.root(new.bytes, new.own) != new.root
        {
            return Err(RegistryError::BadProof);
        }
        c.proven = true;
        Ok(())
    }

    /// The epoch step of volumes: finish a proven compaction once the new
    /// volume is held, drop one whose leaves did not come in time.
    pub(super) fn step_volumes(&mut self, epoch: u64) {
        let running: Vec<(ObjectKey, ObjectKey, bool, u64)> = self
            .shelf
            .compactions
            .iter()
            .map(|(old, c)| (*old, c.new, c.proven, c.deadline))
            .collect();
        for (old, new, proven, deadline) in running {
            let held = self.objects.get(&new).map(|e| e.custody_confirmed);
            match held {
                Some(true) if proven => self.finish_compaction(&old, &new, epoch),
                Some(_) if proven || epoch <= deadline => {}
                Some(_) => {
                    self.shelf.compactions.remove(&old);
                    self.delete(&new, epoch, TombstoneKind::OwnerDeleted);
                }
                None => {
                    self.shelf.compactions.remove(&old);
                }
            }
        }
    }

    fn finish_compaction(&mut self, old: &ObjectKey, new: &ObjectKey, epoch: u64) {
        let moved: Vec<(NftId, u32)> = self
            .shelf
            .bound
            .iter()
            .filter(|(_, b)| b.volume == *old)
            .filter_map(|(nft, b)| {
                self.place_after(old, b.index)
                    .map(|(_, place)| (*nft, place))
            })
            .collect();
        for (nft, place) in moved {
            if let Some(b) = self.shelf.bound.get_mut(&nft) {
                b.volume = *new;
                b.index = place;
            }
        }
        self.shelf.compactions.remove(old);
        // The owner paid for the new volume; what the old one did not spend
        // is the owner's again.
        self.close_stream(old);
        let back = self
            .objects
            .get_mut(old)
            .map(|e| (e.owner, std::mem::take(&mut e.endowment.remaining_balance)));
        if let Some((owner, atoms)) = back {
            self.give_back(owner, atoms);
        }
        self.delete(old, epoch, TombstoneKind::OwnerDeleted);
    }

    /// Forget the volume of a dropped object with everything that names it.
    pub(super) fn forget_volume(&mut self, key: &ObjectKey) {
        if self.shelf.volumes.remove(key).is_none() {
            return;
        }
        self.shelf.compactions.remove(key);
        self.shelf.bound.retain(|_, b| b.volume != *key);
    }
}
