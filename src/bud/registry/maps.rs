//! Reference maps in the registry: the admission of `RegisterMap`, the
//! edges a map writes, what it costs, and the cascade that deletes the parts
//! of a deleted map.
//!
//! A map (codec 28 public, codec 0 sealed with [`MapRef`] in its record)
//! copies byte ranges of up to 1 024 bases. Every rule is checked before any
//! state changes, so a refused map changes no base. The edge tables agree
//! after every operation: each base of a map has the map in its
//! `base_deps`, each part has its map in `part_of`, and a map's entry lists
//! exactly the bases its record's root binds.

use super::*;
use crate::bud::reference::{map_bases_root, MapRef};

/// Most parts the cascade deletes at one epoch step.
const CASCADE_PER_EPOCH: usize = 4_096;

/// Deepest a map stands on maps: a map over plain bases is depth 1.
const MAX_MAP_DEPTH: u8 = 3;

/// A map's edges, as the registry keeps them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MapEntry {
    /// The bases, strictly ascending: a copy's `base_index` is a place here.
    pub bases: Vec<ObjectKey>,
    /// The bases that are the map's own parts, as places in `bases`.
    pub parts: Vec<u16>,
    /// 1 plus the depth of the deepest map among the bases.
    pub depth: u8,
}

/// What registering a map costs, item by item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct MapFees {
    /// The map's own storage, on its object length.
    pub storage: u64,
    /// Extending the bases that are not maps to the map's end.
    pub extensions: u64,
    /// The reference share paid into the foreign bases' endowments.
    pub reference_share: u64,
}

impl MapFees {
    /// The three items together.
    ///
    /// # Errors
    ///
    /// [`RegistryError::FeeOverflow`] when the sum does not fit.
    pub fn total(&self) -> Result<u64, RegistryError> {
        self.storage
            .checked_add(self.extensions)
            .and_then(|t| t.checked_add(self.reference_share))
            .ok_or(RegistryError::FeeOverflow)
    }
}

/// Everything a map's admission decided, before anything changes.
struct Admitted {
    key: ObjectKey,
    expires_at: u64,
    depth: u8,
    fees: MapFees,
    /// The foreign bases and what each receives of the reference share.
    shares: Vec<(ObjectKey, u64)>,
    /// The bases that are not maps: extended to the map's end.
    extend: Vec<ObjectKey>,
}

fn strictly_ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|w| matches!(w, [a, b] if a < b))
}

impl BudRegistry {
    /// A map's edges.
    #[must_use]
    pub fn map(&self, key: &ObjectKey) -> Option<&MapEntry> {
        self.maps.get(key)
    }

    /// The map `part` is a part of.
    #[must_use]
    #[cfg(test)]
    pub fn map_of_part(&self, part: &ObjectKey) -> Option<ObjectKey> {
        self.part_of.get(part).copied()
    }

    /// Whether a map stands on `key`.
    pub(super) fn has_map_dependent(&self, key: &ObjectKey) -> bool {
        self.base_deps
            .get(key)
            .is_some_and(|deps| deps.iter().any(|d| self.maps.contains_key(d)))
    }

    /// The most dependents one foreign base takes: the reference rule's
    /// number under handover, the rebase limit under rebasing.
    pub(super) fn dependents_cap(&self) -> usize {
        match self.params.reference.retire_mode {
            RetireMode::Handover => {
                usize::try_from(self.params.reference.max_dependents).unwrap_or(usize::MAX)
            }
            RetireMode::Rebase => super::super::reference::MAX_DEPENDENTS,
        }
    }

    /// The key a map registers under for `owner`, and whether the same
    /// record already stands there (nothing new is stored, nothing paid).
    fn map_key(
        &self,
        owner: &Address,
        record: &ObjectRecord,
    ) -> Result<(ObjectKey, bool), RegistryError> {
        let raw = record.commitment;
        let public = record.content_id.kind == ContentIdKind::Public;
        let Some(held) = self.objects.get(&raw) else {
            if self.replacements.contains_key(&raw) {
                return Err(RegistryError::BadRecord("commitment was already replaced"));
            }
            return Ok((raw, false));
        };
        if held.record == *record && (held.owner == *owner || (public && held.custody_stands())) {
            return Ok((raw, true));
        }
        // Another party holds the commitment: this owner registers under
        // its own scoped key, as an object does.
        let scoped = Self::claimant_scoped_key(&raw, owner);
        if self.replacements.contains_key(&scoped) {
            return Err(RegistryError::BadRecord("commitment was already replaced"));
        }
        match self.objects.get(&scoped) {
            Some(own) if own.record == *record => Ok((scoped, true)),
            Some(_) => Err(RegistryError::BadRecord("the scoped commitment is held")),
            None => Ok((scoped, false)),
        }
    }

    /// Every base of a map, checked in order: the deepest map it stands on,
    /// how many bytes its owner already holds, the foreign bases it pays a
    /// share of, and the bases its life extends.
    fn walk_map_bases(
        &self,
        owner: &Address,
        public: bool,
        bases: &[ObjectKey],
        parts: &[u16],
        expires_at: u64,
    ) -> Result<MapBases, RegistryError> {
        let cap = self.dependents_cap();
        let mut depth: u8 = 0;
        let mut owned_len: u64 = 0;
        let mut foreign = Vec::new();
        let mut extend = Vec::new();
        for (place, base) in bases.iter().enumerate() {
            let entry = self
                .objects
                .get(base)
                .ok_or(RegistryError::BadBase("unknown base"))?;
            if self.retiring.contains(base) {
                return Err(RegistryError::BadBase("the base is retiring"));
            }
            if self.replacements.get(base).is_some_and(|r| !r.finalized) {
                return Err(RegistryError::BadBase("the base is being replaced"));
            }
            let base_public = entry.record.content_id.kind == ContentIdKind::Public;
            if public != base_public {
                return Err(RegistryError::BadBase(
                    "a map and its bases share their visibility",
                ));
            }
            let own = entry.owner == *owner;
            if !public && !own {
                return Err(RegistryError::CrossOwnerDependency);
            }
            let is_map = self.maps.get(base);
            if entry.record.reference.base.is_some() {
                return Err(RegistryError::BadBase("a derivative is never a map's base"));
            }
            if own {
                owned_len = owned_len.saturating_add(entry.record.content_id.len);
            } else {
                if is_map.is_some() {
                    return Err(RegistryError::BadBase("a foreign base stands alone"));
                }
                if !entry.custody_confirmed {
                    return Err(RegistryError::BadBase("the base is not live"));
                }
                if entry.record.reference.no_base {
                    return Err(RegistryError::BadBase("the base refuses dependents"));
                }
                if self.base_deps.get(base).map_or(0, BTreeSet::len) >= cap {
                    return Err(RegistryError::BadBase("the base has its most dependents"));
                }
                foreign.push(*base);
            }
            match is_map {
                Some(inner) => {
                    depth = depth.max(inner.depth);
                    if entry.expires_at < expires_at {
                        return Err(RegistryError::BadBase("a map base ends before the map"));
                    }
                }
                None => extend.push(*base),
            }
            let is_part = u16::try_from(place).is_ok_and(|p| parts.binary_search(&p).is_ok());
            if is_part && (!own || self.part_of.contains_key(base)) {
                return Err(RegistryError::BadBase(
                    "a part is its owner's and belongs to one map",
                ));
            }
        }
        Ok(MapBases {
            depth,
            owned_len,
            foreign,
            extend,
        })
    }

    /// Check a map against every rule and price it; nothing changes.
    fn admit_map(
        &self,
        owner: &Address,
        record: &ObjectRecord,
        bases: &[ObjectKey],
        parts: &[u16],
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<Option<Admitted>, RegistryError> {
        check_map_shape(record, bases, parts)?;
        check_record(record, &self.params)?;
        self.check_holders()?;
        if lifetime_epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        let expires_at = epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        let public = record.content_id.kind == ContentIdKind::Public;
        if public && self.takedowns.contains(&record.content_id.digest) {
            return Err(RegistryError::TakenDown);
        }
        let (key, dedup) = self.map_key(owner, record)?;
        if dedup {
            return Ok(None);
        }
        if self.is_taken_down_key(&key) {
            return Err(RegistryError::Tombstoned);
        }
        if bases.contains(&key) {
            return Err(RegistryError::BadBase("a map is not its own base"));
        }
        let MapBases {
            depth,
            owned_len,
            foreign,
            extend,
        } = self.walk_map_bases(owner, public, bases, parts, expires_at)?;
        let depth = depth.saturating_add(1);
        if depth > MAX_MAP_DEPTH {
            return Err(RegistryError::BadBase("maps stand at most three deep"));
        }
        let schedule = self.params.fee_schedule();
        let storage = storage_fee_for_epochs(
            FeeRecord::from_rule(record).user_physical_bytes,
            lifetime_epochs,
            &schedule,
        )
        .map_err(fee_error)?;
        let mut extensions: u64 = 0;
        for base in &extend {
            extensions = extensions
                .checked_add(self.base_extension_fee(base, expires_at)?)
                .ok_or(RegistryError::FeeOverflow)?;
        }
        let shares = if public {
            self.reference_shares(
                (record.content_id.len, record.object_len),
                owned_len,
                lifetime_epochs,
                &foreign,
            )?
        } else {
            Vec::new()
        };
        let reference_share = shares
            .iter()
            .try_fold(0u64, |t, (_, fee)| t.checked_add(*fee))
            .ok_or(RegistryError::FeeOverflow)?;
        Ok(Some(Admitted {
            key,
            expires_at,
            depth,
            fees: MapFees {
                storage,
                extensions,
                reference_share,
            },
            shares,
            extend,
        }))
    }

    /// The reference share of a public map: the bytes it borrows from
    /// others (its content less its own object and its own bases), priced
    /// as storage at one and a half times their size for its lifetime, at
    /// `fees.reference_share_ppm`; split evenly over the foreign bases, the
    /// remainder to the first.
    fn reference_shares(
        &self,
        (content_len, object_len): (u64, u64),
        owned_len: u64,
        lifetime_epochs: u64,
        foreign: &[ObjectKey],
    ) -> Result<Vec<(ObjectKey, u64)>, RegistryError> {
        let borrowed = content_len
            .saturating_sub(object_len)
            .saturating_sub(owned_len);
        let Some(first) = foreign.first() else {
            return Ok(Vec::new());
        };
        if borrowed == 0 {
            return Ok(Vec::new());
        }
        let weighted = borrowed
            .checked_mul(3)
            .map(|b| b.div_ceil(2))
            .ok_or(RegistryError::FeeOverflow)?;
        let full = storage_fee_for_epochs(weighted, lifetime_epochs, &self.params.fee_schedule())
            .map_err(fee_error)?;
        let share = u64::try_from(
            u128::from(full) * u128::from(self.params.fees.reference_share_ppm) / 1_000_000,
        )
        .map_err(|_| RegistryError::FeeOverflow)?;
        let n = foreign.len() as u64;
        let each = share / n;
        let rest = share - each * n;
        Ok(foreign
            .iter()
            .map(|b| (*b, if b == first { each + rest } else { each }))
            .collect())
    }

    /// What `RegisterMap` costs `owner`, item by item: all zero when the
    /// same record already stands (nothing is stored or paid).
    ///
    /// # Errors
    ///
    /// Any refusal [`Self::register_map`] would give.
    pub fn map_fees(
        &self,
        owner: &Address,
        record: &ObjectRecord,
        bases: &[ObjectKey],
        parts: &[u16],
        lifetime_epochs: u64,
    ) -> Result<MapFees, RegistryError> {
        Ok(self
            .admit_map(owner, record, bases, parts, self.epoch, lifetime_epochs)?
            .map(|a| a.fees)
            .unwrap_or_default())
    }

    /// The three fee items of a map of `object_len` bytes rebuilding
    /// `content_len` bytes over `bases` for `owner`, before its record
    /// exists: what a client is quoted. Bases that are not registered are
    /// left out; no admission rule is checked.
    ///
    /// # Errors
    ///
    /// [`RegistryError::FeeOverflow`] and the fee schedule's refusals.
    pub fn map_fee_items(
        &self,
        owner: &Address,
        public: bool,
        (object_len, content_len): (u64, u64),
        bases: &[ObjectKey],
        lifetime_epochs: u64,
    ) -> Result<MapFees, RegistryError> {
        let expires_at = self
            .epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        let storage = storage_fee_for_epochs(
            FeeRecord::from_layout(object_len, &super::super::limits::Profile::P0)
                .user_physical_bytes,
            lifetime_epochs,
            &self.params.fee_schedule(),
        )
        .map_err(fee_error)?;
        let mut extensions: u64 = 0;
        let mut owned_len: u64 = 0;
        let mut foreign = Vec::new();
        for base in bases {
            let Some(entry) = self.objects.get(base) else {
                continue;
            };
            if entry.owner == *owner {
                owned_len = owned_len.saturating_add(entry.record.content_id.len);
            } else {
                foreign.push(*base);
            }
            if !self.maps.contains_key(base) {
                extensions = extensions
                    .checked_add(self.base_extension_fee(base, expires_at)?)
                    .ok_or(RegistryError::FeeOverflow)?;
            }
        }
        let reference_share = if public {
            self.reference_shares(
                (content_len, object_len),
                owned_len,
                lifetime_epochs,
                &foreign,
            )?
            .iter()
            .try_fold(0u64, |t, (_, fee)| t.checked_add(*fee))
            .ok_or(RegistryError::FeeOverflow)?
        } else {
            0
        };
        Ok(MapFees {
            storage,
            extensions,
            reference_share,
        })
    }

    /// `RegisterMap`: store a map, write its edges, extend the bases that
    /// are not maps to its end and pay the reference share into the
    /// foreign bases' endowments. Every rule is checked first.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] for a map, a base or a part the rules refuse.
    pub fn register_map(
        &mut self,
        owner: Address,
        record: ObjectRecord,
        bases: &[ObjectKey],
        parts: &[u16],
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<Registered, RegistryError> {
        let Some(admitted) =
            self.admit_map(&owner, &record, bases, parts, epoch, lifetime_epochs)?
        else {
            let (key, _) = self.map_key(&owner, &record)?;
            return Ok(Registered::Deduplicated(key));
        };
        let Admitted {
            key,
            expires_at,
            depth,
            fees,
            shares,
            extend,
        } = admitted;
        let fee_record = FeeRecord::from_rule(&record);
        let endowment = ObjectEndowment::new(fee_record, self.split_fee(fees.storage));
        let due = epoch.saturating_add(self.params.placement.seed_lag_epochs);
        self.tombstones.remove(&key);
        self.insert_object(
            key,
            ObjectEntry {
                record,
                owner,
                references: BTreeSet::new(),
                expires_at,
                custody: Custody::new(due, self.bounds()),
                endowment,
                custody_confirmed: false,
            },
        );
        for (place, base) in bases.iter().enumerate() {
            self.base_deps.entry(*base).or_default().insert(key);
            if u16::try_from(place).is_ok_and(|p| parts.binary_search(&p).is_ok()) {
                self.part_of.insert(*base, key);
            }
        }
        for base in &extend {
            self.bond_base_lifetime(base, expires_at);
        }
        for (base, fee) in shares {
            self.deposit_fee(&base, fee);
        }
        self.maps.insert(
            key,
            MapEntry {
                bases: bases.to_vec(),
                parts: parts.to_vec(),
                depth,
            },
        );
        Ok(Registered::New(key))
    }

    /// Forget the edges of `key`, a dropped object: as a map, its bases no
    /// longer carry it and its parts go to the cascade under `owner`; as a
    /// part, its map no longer lists it as one.
    pub(super) fn unlink_map(&mut self, key: &ObjectKey, owner: Address) {
        if let Some(map) = self.part_of.remove(key) {
            if let Some(entry) = self.maps.get_mut(&map) {
                if let Some(place) = entry.bases.iter().position(|b| b == key) {
                    if let Ok(place) = u16::try_from(place) {
                        entry.parts.retain(|p| *p != place);
                    }
                }
            }
        }
        let Some(entry) = self.maps.remove(key) else {
            return;
        };
        for base in &entry.bases {
            if let Some(deps) = self.base_deps.get_mut(base) {
                deps.remove(key);
                if deps.is_empty() {
                    self.base_deps.remove(base);
                }
            }
        }
        for place in &entry.parts {
            if let Some(part) = entry.bases.get(usize::from(*place)) {
                if self.part_of.get(part) == Some(key) {
                    self.part_of.remove(part);
                }
                self.cascade.push((*part, owner));
            }
        }
    }

    /// Delete, in order, at most [`CASCADE_PER_EPOCH`] parts deleted maps
    /// left: a part goes only while its owner is still the one it was
    /// queued for and nothing stands on it (no NFT, no dependent, no other
    /// map). A part that is a map queues its own parts in turn.
    pub(super) fn drain_cascade(&mut self, epoch: u64) {
        let n = self.cascade.len().min(CASCADE_PER_EPOCH);
        let batch: Vec<(ObjectKey, Address)> = self.cascade.drain(..n).collect();
        for (part, owner) in batch {
            let free = self.objects.get(&part).is_some_and(|e| {
                e.owner == owner
                    && e.references.is_empty()
                    && !self.retiring.contains(&part)
                    && !self.part_of.contains_key(&part)
                    && self.base_deps.get(&part).is_none_or(BTreeSet::is_empty)
            });
            if free {
                self.delete(&part, epoch, TombstoneKind::OwnerDeleted);
            }
        }
    }

    /// The edge tables agree: every map's bases carry it, every part names
    /// a map that lists it, and no edge names a map that is gone.
    #[must_use]
    #[cfg(test)]
    pub fn map_edges_agree(&self) -> bool {
        let maps_ok = self.maps.iter().all(|(key, entry)| {
            self.objects.contains_key(key)
                && entry
                    .bases
                    .iter()
                    .all(|b| self.base_deps.get(b).is_some_and(|d| d.contains(key)))
                && entry.parts.iter().all(|p| {
                    entry
                        .bases
                        .get(usize::from(*p))
                        .is_some_and(|b| self.part_of.get(b) == Some(key))
                })
        });
        let parts_ok = self.part_of.iter().all(|(part, map)| {
            self.maps.get(map).is_some_and(|entry| {
                entry
                    .bases
                    .iter()
                    .position(|b| b == part)
                    .and_then(|place| u16::try_from(place).ok())
                    .is_some_and(|place| entry.parts.contains(&place))
            })
        });
        let deps_ok = self
            .base_deps
            .iter()
            .flat_map(|(base, deps)| deps.iter().map(move |d| (base, d)))
            .filter(|(_, d)| self.maps.contains_key(*d))
            .all(|(base, d)| self.maps.get(d).is_some_and(|e| e.bases.contains(base)));
        maps_ok && parts_ok && deps_ok
    }

    /// Whether every object still has what it stands on.
    #[must_use]
    #[cfg(test)]
    pub fn every_base_lives(&self) -> bool {
        self.objects
            .keys()
            .flat_map(|key| self.bases_of(key))
            .all(|base| self.objects.contains_key(&base))
    }

    /// The map field of `record` for `bases`.
    #[must_use]
    pub fn map_ref(bases: &[ObjectKey]) -> Option<MapRef> {
        Some(MapRef {
            bases_root: map_bases_root(bases),
            base_count: u16::try_from(bases.len()).ok()?,
        })
    }
}

/// What a map's bases add up to, before its fees.
struct MapBases {
    depth: u8,
    owned_len: u64,
    foreign: Vec<ObjectKey>,
    extend: Vec<ObjectKey>,
}

/// The rules a map's record, bases and parts meet on their own: the
/// bases bound by the record, ascending, the parts naming bases, and an
/// open codec.
fn check_map_shape(
    record: &ObjectRecord,
    bases: &[ObjectKey],
    parts: &[u16],
) -> Result<(), RegistryError> {
    let map = record
        .reference
        .map
        .ok_or(RegistryError::BadBase("a map names its bases"))?;
    if bases.is_empty()
        || u64::try_from(bases.len()).map_or(true, |n| n > bud_codec::map::MAX_MAP_BASES)
        || usize::from(map.base_count) != bases.len()
        || map.bases_root != map_bases_root(bases)
        || !strictly_ascending(bases)
    {
        return Err(RegistryError::BadBase(
            "the bases are 1 to 1024, ascending, and bound by the record",
        ));
    }
    if !strictly_ascending(parts) || parts.iter().any(|p| usize::from(*p) >= bases.len()) {
        return Err(RegistryError::BadBase("parts name bases, ascending"));
    }
    if !crate::bud::bof1::codec_is_registered(record.codec)
        || !bud_codec::is_open(record.codec)
        || !crate::bud::bof1::codec_is_open_on_testnet(record.codec)
    {
        return Err(RegistryError::CodecNotOpen(record.codec));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::limits::{BudLimits, Profile};
    use super::super::super::pipeline::{committed_symbols, prepare_public_upload};
    use super::*;

    const P: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    fn addr(b: u8) -> Address {
        [b; 32]
    }

    /// A public record over content fixed by `seed`.
    fn public(seed: u8) -> ObjectRecord {
        let content: Vec<u8> = (0u16..900)
            .map(|i| (i as u8).wrapping_mul(seed | 1).wrapping_add(seed))
            .collect();
        let space = committed_symbols(&P, &BudParams::default()).unwrap();
        prepare_public_upload(&content, &P, &BudLimits::default(), space)
            .unwrap()
            .record
    }

    /// A live public base of `owner`, fixed by `seed`.
    fn base(r: &mut BudRegistry, owner: u8, seed: u8, lifetime: u64) -> ObjectKey {
        let epoch = r.epoch;
        let Registered::New(key) = r
            .register_placed(addr(owner), public(seed), epoch, lifetime)
            .unwrap()
        else {
            panic!("a fresh base registers new");
        };
        key
    }

    /// A public map record over `bases` whose content is `content_len`.
    fn map_record(seed: u8, bases: &[ObjectKey], content_len: u64) -> ObjectRecord {
        let mut record = public(seed);
        record.codec = bud_codec::map::REFERENCE_MAP;
        record.content_id.len = content_len;
        // A map names its bases in its own field only: the sketch a public
        // upload computes for its content does not belong on it.
        record.reference = Default::default();
        record.reference.map = BudRegistry::map_ref(bases);
        record
    }

    fn sorted(mut keys: Vec<ObjectKey>) -> Vec<ObjectKey> {
        keys.sort_unstable();
        keys
    }

    fn register(
        r: &mut BudRegistry,
        owner: u8,
        record: ObjectRecord,
        bases: &[ObjectKey],
        parts: &[u16],
        lifetime: u64,
    ) -> Result<ObjectKey, RegistryError> {
        let epoch = r.epoch;
        match r.register_map(addr(owner), record, bases, parts, epoch, lifetime)? {
            Registered::New(key) => {
                r.ack_all(&key);
                Ok(key)
            }
            other => panic!("expected a new map, got {other:?}"),
        }
    }

    fn place(bases: &[ObjectKey], key: &ObjectKey) -> u16 {
        u16::try_from(bases.iter().position(|b| b == key).unwrap()).unwrap()
    }

    #[test]
    fn a_map_registers_its_edges_and_bonds_its_leaf_bases() {
        let mut r = BudRegistry::with_full_custodians(4);
        let own = base(&mut r, 1, 1, 50);
        let foreign = base(&mut r, 2, 2, 50);
        let bases = sorted(vec![own, foreign]);
        let parts = [place(&bases, &own)];
        let map = register(&mut r, 1, map_record(3, &bases, 1_800), &bases, &parts, 400).unwrap();
        let entry = r.map(&map).unwrap();
        assert_eq!(entry.bases, bases);
        assert_eq!(entry.depth, 1);
        assert_eq!(r.map_of_part(&own), Some(map));
        assert_eq!(r.map_of_part(&foreign), None);
        let end = r.object(&map).unwrap().expires_at;
        for b in &bases {
            assert!(r.base_deps.get(b).unwrap().contains(&map));
            assert!(
                r.object(b).unwrap().expires_at >= end,
                "a leaf base is bonded"
            );
        }
        assert!(r.map_edges_agree());
    }

    #[test]
    fn a_map_over_an_unknown_retiring_or_private_base_is_refused() {
        let mut r = BudRegistry::with_full_custodians(4);
        let own = base(&mut r, 1, 1, 50);
        let unknown = sorted(vec![own, [0xEE; 32]]);
        assert_eq!(
            register(&mut r, 1, map_record(3, &unknown, 1_800), &unknown, &[], 50),
            Err(RegistryError::BadBase("unknown base"))
        );
        // A foreign base its owner deleted while a map stood on it is
        // handed over, and retiring: no new map stands on it.
        let foreign = base(&mut r, 2, 2, 50);
        let first = vec![foreign];
        register(&mut r, 1, map_record(4, &first, 1_800), &first, &[], 50).unwrap();
        let epoch = r.epoch;
        r.delete_object(&foreign, &addr(2), epoch).unwrap();
        assert!(r.is_retiring(&foreign));
        assert_eq!(
            register(&mut r, 3, map_record(5, &first, 1_800), &first, &[], 50),
            Err(RegistryError::BadBase("the base is retiring"))
        );
        // A public map never stands on a sealed base.
        let mut private = public(6);
        private.content_id.kind = ContentIdKind::Sealed;
        private.codec = 0;
        // Sealed content carries no sketch of its plaintext.
        private.reference.sketch = None;
        let mut r2 = BudRegistry::with_full_custodians(4);
        let pkey = match r2.register_placed(addr(2), private, 0, 50).unwrap() {
            Registered::New(k) => k,
            other => panic!("{other:?}"),
        };
        let only = vec![pkey];
        assert!(register(&mut r2, 1, map_record(8, &only, 1_800), &only, &[], 50).is_err());
    }

    /// The rebase rule writes no other bytes under a map, so an owner cannot
    /// take a base from under its own map either.
    #[test]
    fn an_owner_keeps_what_its_own_map_stands_on_under_either_rule() {
        for mode in [RetireMode::Handover, RetireMode::Rebase] {
            let mut r = BudRegistry::with_full_custodians(4);
            let mut params = *r.params();
            params.reference.retire_mode = mode;
            r.set_params(params);
            let own = vec![base(&mut r, 1, 1, 500)];
            let map = register(&mut r, 1, map_record(3, &own, 900), &own, &[], 400).unwrap();
            let epoch = r.epoch;
            assert_eq!(
                r.delete_object(&own[0], &addr(1), epoch),
                Err(RegistryError::HasDependents)
            );
            for epoch in epoch + 1..epoch + 6 {
                r.begin_epoch(epoch, [7; 32], [7; 32], r.directory.clone());
            }
            assert!(r.object(&own[0]).is_some() && r.map(&map).is_some());
            assert!(r.map_edges_agree());
        }
    }

    #[test]
    fn neither_a_map_nor_its_base_is_replaced() {
        let mut r = BudRegistry::with_full_custodians(4);
        let bases = vec![base(&mut r, 1, 1, 500)];
        let map = register(&mut r, 1, map_record(3, &bases, 900), &bases, &[], 400).unwrap();
        let schemes = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let chain = crate::core::transaction::DEFAULT_CHAIN_ID;
        let root = r.state_root();
        for old in [bases[0], map] {
            let mut other = r.object(&old).unwrap().record.clone();
            other.commitment = [0x5A; 32];
            let keys = std::collections::BTreeMap::new();
            let context = (chain, r.epoch, &keys, &schemes);
            assert_eq!(
                r.replace_object((addr(10), 10_000), &old, other, &[], context),
                Err(RegistryError::BadBase(
                    "a map and what it stands on are never replaced"
                ))
            );
        }
        assert_eq!(r.state_root(), root);
    }

    #[test]
    fn a_fourth_level_of_maps_is_refused() {
        let mut r = BudRegistry::with_full_custodians(4);
        let mut below = base(&mut r, 1, 1, 500);
        let mut lifetime = 400;
        for level in 1..=3u8 {
            let bases = vec![below];
            below = register(
                &mut r,
                1,
                map_record(10 + level, &bases, 1_800),
                &bases,
                &[],
                lifetime,
            )
            .unwrap();
            assert_eq!(r.map(&below).unwrap().depth, level);
            lifetime -= 50;
        }
        let bases = vec![below];
        assert_eq!(
            register(&mut r, 1, map_record(20, &bases, 1_800), &bases, &[], 100),
            Err(RegistryError::BadBase("maps stand at most three deep"))
        );
        assert!(r.map_edges_agree());
    }

    #[test]
    fn a_foreign_map_cannot_be_a_base() {
        let mut r = BudRegistry::with_full_custodians(4);
        let leaf = base(&mut r, 2, 1, 500);
        let bases = vec![leaf];
        let theirs = register(&mut r, 2, map_record(2, &bases, 1_800), &bases, &[], 400).unwrap();
        let over = vec![theirs];
        assert_eq!(
            register(&mut r, 1, map_record(3, &over, 1_800), &over, &[], 100),
            Err(RegistryError::BadBase("a foreign base stands alone"))
        );
    }

    #[test]
    fn the_reference_share_reaches_the_foreign_bases_endowments() {
        let mut r = BudRegistry::with_full_custodians(4);
        let own = base(&mut r, 1, 1, 500);
        let a = base(&mut r, 2, 2, 500);
        let b = base(&mut r, 3, 3, 500);
        let bases = sorted(vec![own, a, b]);
        let record = map_record(4, &bases, 1 << 20);
        let fees = r.map_fees(&addr(1), &record, &bases, &[], 100).unwrap();
        assert!(
            fees.reference_share > 0,
            "a public map borrowing bytes pays a share"
        );
        let before =
            |r: &BudRegistry, k: &ObjectKey| r.object(k).unwrap().endowment.total_deposited;
        let (own0, a0, b0) = (before(&r, &own), before(&r, &a), before(&r, &b));
        register(&mut r, 1, record, &bases, &[], 100).unwrap();
        let gained_a = before(&r, &a) - a0;
        let gained_b = before(&r, &b) - b0;
        assert!(
            gained_a > 0 && gained_b > 0,
            "each foreign base receives its part"
        );
        let paid = fees.reference_share / 2;
        assert!(gained_a.min(gained_b) >= paid, "the share is split evenly");
        assert_eq!(
            before(&r, &own),
            own0,
            "the owner's own base takes no share"
        );
    }

    #[test]
    fn deleting_a_map_drops_its_parts_and_nothing_else() {
        let mut r = BudRegistry::with_full_custodians(4);
        let part = base(&mut r, 1, 1, 50);
        let kept = base(&mut r, 1, 2, 50);
        let foreign = base(&mut r, 2, 3, 50);
        let bases = sorted(vec![part, kept, foreign]);
        let parts = [place(&bases, &part)];
        let map = register(&mut r, 1, map_record(4, &bases, 1_800), &bases, &parts, 100).unwrap();
        let epoch = r.epoch;
        r.delete_object(&map, &addr(1), epoch).unwrap();
        assert!(r.object(&map).is_none());
        assert!(r.map_edges_agree());
        let next = epoch + 1;
        let directory = r.directory.clone();
        r.begin_epoch(next, [1; 32], [1; 32], directory);
        assert!(r.object(&part).is_none(), "the part goes with its map");
        assert!(r.object(&kept).is_some(), "a base that is not a part stays");
        assert!(r.object(&foreign).is_some(), "a foreign base stays");
        assert!(r.cascade.is_empty());
        assert!(r.map_edges_agree());
    }

    #[test]
    fn a_part_cannot_be_deleted_under_its_map() {
        let mut r = BudRegistry::with_full_custodians(4);
        let part = base(&mut r, 1, 1, 50);
        let bases = vec![part];
        register(&mut r, 1, map_record(2, &bases, 1_800), &bases, &[0], 100).unwrap();
        let epoch = r.epoch;
        assert_eq!(
            r.delete_object(&part, &addr(1), epoch),
            Err(RegistryError::HasDependents)
        );
        assert!(r.object(&part).is_some());
    }

    #[test]
    fn a_base_never_expires_before_a_map_that_stands_on_it() {
        let mut r = BudRegistry::with_full_custodians(4);
        let short = base(&mut r, 2, 1, 5);
        let bases = vec![short];
        let map = register(&mut r, 1, map_record(2, &bases, 1_800), &bases, &[], 200).unwrap();
        let end = r.object(&map).unwrap().expires_at;
        assert!(r.object(&short).unwrap().expires_at >= end);
        // A map base must already outlive the map over it.
        let mut r = BudRegistry::with_full_custodians(4);
        let leaf = base(&mut r, 1, 1, 500);
        let inner_bases = vec![leaf];
        let inner = register(
            &mut r,
            1,
            map_record(3, &inner_bases, 1_800),
            &inner_bases,
            &[],
            20,
        )
        .unwrap();
        let outer = vec![inner];
        assert_eq!(
            register(&mut r, 1, map_record(4, &outer, 1_800), &outer, &[], 400),
            Err(RegistryError::BadBase("a map base ends before the map"))
        );
    }

    #[test]
    fn a_refused_map_changes_no_base() {
        let mut r = BudRegistry::with_full_custodians(4);
        let good = base(&mut r, 2, 1, 5);
        let bases = sorted(vec![good, [0xEE; 32]]);
        let root = r.state_root();
        let epoch = r.epoch;
        assert!(r
            .register_map(
                addr(1),
                map_record(2, &bases, 1_800),
                &bases,
                &[],
                epoch,
                400
            )
            .is_err());
        assert_eq!(r.state_root(), root);
        // Bases out of order, a root that binds other bases, a part out of
        // range: each refused before anything changes.
        let good_only = vec![good];
        let wrong_root = map_record(3, &[[0xAA; 32]], 1_800);
        assert!(r
            .register_map(addr(1), wrong_root, &good_only, &[], epoch, 400)
            .is_err());
        assert!(r
            .register_map(
                addr(1),
                map_record(4, &good_only, 1_800),
                &good_only,
                &[1],
                epoch,
                400
            )
            .is_err());
        assert_eq!(r.state_root(), root);
    }

    #[test]
    fn the_edge_tables_agree_after_every_operation() {
        let mut r = BudRegistry::with_full_custodians(4);
        let a = base(&mut r, 1, 1, 500);
        let b = base(&mut r, 1, 2, 500);
        let c = base(&mut r, 2, 3, 500);
        assert!(r.map_edges_agree());
        let first = sorted(vec![a, c]);
        let m1 = register(
            &mut r,
            1,
            map_record(4, &first, 1_800),
            &first,
            &[place(&first, &a)],
            300,
        )
        .unwrap();
        assert!(r.map_edges_agree());
        let second = sorted(vec![m1, b]);
        let m2 = register(
            &mut r,
            1,
            map_record(5, &second, 1_800),
            &second,
            &[place(&second, &m1)],
            200,
        )
        .unwrap();
        assert!(r.map_edges_agree());
        assert_eq!(r.map(&m2).unwrap().depth, 2);
        let epoch = r.epoch;
        r.delete_object(&m2, &addr(1), epoch).unwrap();
        assert!(r.map_edges_agree());
        for step in 1..=3 {
            let directory = r.directory.clone();
            r.begin_epoch(epoch + step, [2; 32], [2; 32], directory);
            assert!(r.map_edges_agree());
        }
        assert!(r.object(&m1).is_none(), "a part that is a map goes");
        assert!(r.object(&a).is_none(), "and its own parts after it");
        assert!(r.object(&b).is_some() && r.object(&c).is_some());
    }
}
