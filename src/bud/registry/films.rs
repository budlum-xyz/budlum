//! QR videos in the registry: the admission of `RegisterFilm`, what one may
//! lean on and what it pays for that.
//!
//! A public object of codec 29 is a video written as its differences from
//! contents both sides hold. Its record binds the objects it leans on, its
//! registration carries the first symbol, and the chain holds the two
//! together: the cover in that symbol names exactly the contents of those
//! objects. No scene is played here; the registry reads a header and a list
//! of names.
//!
//! The edges are those of a reference map ([`MapEntry`]), so a source lives
//! as long as what leans on it and is handed over, not deleted, when its
//! owner lets go. Two rules are the videos' own: one may lean on another, in
//! rows of at most `refs.chain_max_differences`, and what a cold reader
//! fetches in all stays within `refs.read_budget`.

use super::*;
use crate::bud::film::{check_sources, FilmHead, MAX_FILM_CONTENT};
use crate::bud::reference::MapRef;

/// Everything a video's admission decided, before anything changes.
struct AdmittedFilm {
    key: ObjectKey,
    expires_at: u64,
    depth: u8,
    fees: MapFees,
    /// What each source's endowment receives beyond its extension.
    shares: Vec<(ObjectKey, u64)>,
}

/// What the extensions of the sources cost, and what each source is owed.
type SourceShares = (u64, Vec<(ObjectKey, u64)>);

impl BudRegistry {
    /// Whether `key` is a reference map: it copies byte ranges, and a reader
    /// rebuilds it from the inside out. A video with sources is none.
    pub(super) fn is_map(&self, key: &ObjectKey) -> bool {
        self.maps.contains_key(key) && !self.is_film(key)
    }

    /// Whether `key` is a public QR video.
    fn is_film(&self, key: &ObjectKey) -> bool {
        self.objects
            .get(key)
            .is_some_and(|e| e.record.codec == bud_codec::QRV)
    }

    /// The objects among `bases` and everything videos among them lean on
    /// that end before `expires_at`. What ends later is not walked: its own
    /// sources already outlive it.
    pub(super) fn ending_before(&self, bases: &[ObjectKey], expires_at: u64) -> Vec<ObjectKey> {
        let mut seen: BTreeSet<ObjectKey> = BTreeSet::new();
        let mut stack: Vec<ObjectKey> = bases.iter().rev().copied().collect();
        let mut out = Vec::new();
        while let Some(key) = stack.pop() {
            let ends = self.objects.get(&key).map(|e| e.expires_at);
            if ends.is_none_or(|e| e >= expires_at) || self.is_map(&key) || !seen.insert(key) {
                continue;
            }
            out.push(key);
            if self.is_film(&key) {
                if let Some(entry) = self.maps.get(&key) {
                    stack.extend(entry.bases.iter().rev());
                }
            }
        }
        out
    }

    /// What extending `bases`, and all that videos among them lean on, to
    /// `expires_at` costs.
    pub(super) fn extensions_fee(
        &self,
        bases: &[ObjectKey],
        expires_at: u64,
    ) -> Result<u64, RegistryError> {
        self.ending_before(bases, expires_at)
            .iter()
            .try_fold(0u64, |sum, key| {
                sum.checked_add(self.base_extension_fee(key, expires_at)?)
                    .ok_or(RegistryError::FeeOverflow)
            })
    }

    /// The bytes a reader with nothing fetches of what `sources` are and
    /// lean on, each object once. Refused above `budget`: the walk ends
    /// there, so its work is bounded by the budget and the rows' length.
    pub(super) fn cold_bytes(
        &self,
        sources: &[ObjectKey],
        budget: u64,
    ) -> Result<u64, RegistryError> {
        let most = usize::try_from(
            u64::from(self.params.refs.max_refs)
                * u64::from(self.params.refs.chain_max_differences),
        )
        .unwrap_or(usize::MAX);
        let mut seen: BTreeSet<ObjectKey> = BTreeSet::new();
        let mut stack: Vec<ObjectKey> = sources.to_vec();
        let mut bytes = 0u64;
        while let Some(key) = stack.pop() {
            if !seen.insert(key) {
                continue;
            }
            bytes = bytes.saturating_add(self.objects.get(&key).map_or(0, |e| e.record.object_len));
            if bytes > budget || seen.len() > most {
                return Err(RegistryError::BadBase(
                    "a cold reader would fetch more than the read budget",
                ));
            }
            if let Some(entry) = self.maps.get(&key) {
                stack.extend(entry.bases.iter());
            }
        }
        Ok(bytes)
    }

    /// Every source of a video, checked in order. The longest row of videos
    /// it stands on.
    fn walk_sources(&self, owner: &Address, sources: &[ObjectKey]) -> Result<u8, RegistryError> {
        let cap = self.dependents_cap();
        let mut depth = 0u8;
        let mut names = BTreeSet::new();
        for source in sources {
            let entry = self
                .objects
                .get(source)
                .ok_or(RegistryError::BadBase("unknown source"))?;
            if entry.record.content_id.kind != ContentIdKind::Public {
                return Err(RegistryError::BadBase(
                    "a public video never leans on sealed content",
                ));
            }
            if self.retiring.contains(source) {
                return Err(RegistryError::BadBase("the source is retiring"));
            }
            if self.replacements.get(source).is_some_and(|r| !r.finalized) {
                return Err(RegistryError::BadBase("the source is being replaced"));
            }
            if self.volume(source).is_some() || self.is_map(source) {
                return Err(RegistryError::BadBase(
                    "a source is one content in one object",
                ));
            }
            self.refuse_parity(source)?;
            if entry.record.reference.base.is_some() {
                return Err(RegistryError::BadBase("a derivative is never a source"));
            }
            if entry.record.reference.no_base {
                return Err(RegistryError::BadBase("the source refuses dependents"));
            }
            if entry.owner != *owner && !entry.custody_confirmed {
                return Err(RegistryError::BadBase("the source is not live"));
            }
            if self.base_deps.get(source).map_or(0, BTreeSet::len) >= cap {
                return Err(RegistryError::BadBase("the source has its most dependents"));
            }
            let name = entry
                .record
                .reference
                .name
                .ok_or(RegistryError::BadBase("the source has no name"))?;
            if !names.insert(name) {
                return Err(RegistryError::BadBase("two sources of one name"));
            }
            if self.is_film(source) {
                depth = depth.max(self.maps.get(source).map_or(0, |m| m.depth));
            }
        }
        Ok(depth)
    }

    /// Check a video against every rule and price it; nothing changes.
    fn admit_film(
        &self,
        owner: &Address,
        (record, sources, head): (&ObjectRecord, &[ObjectKey], &FilmHead),
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<Option<AdmittedFilm>, RegistryError> {
        if !self.params.qrv_rule_1_at(epoch) {
            return Err(RegistryError::CodecNotOpen(bud_codec::QRV));
        }
        let refs = &self.params.refs;
        if record.codec != bud_codec::QRV
            || record.content_id.kind != ContentIdKind::Public
            || record.content_id.len > MAX_FILM_CONTENT
        {
            return Err(RegistryError::BadRecord(
                "a QR video is one public content of up to 1 GiB",
            ));
        }
        let bound = if sources.is_empty() {
            None
        } else {
            MapRef::of(sources)
        };
        if sources.len() > usize::try_from(refs.max_refs).unwrap_or(usize::MAX)
            || record.reference.map != bound
            || sources.windows(2).any(|w| matches!(w, [a, b] if a >= b))
        {
            return Err(RegistryError::BadBase(
                "the sources are at most 16, ascending, and bound by the record",
            ));
        }
        check_record(record, &self.params, epoch)?;
        self.check_holders()?;
        if lifetime_epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        let expires_at = epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        if self.takedowns.contains(&record.content_id.digest) {
            return Err(RegistryError::TakenDown);
        }
        let (key, held) = self.map_key(owner, record)?;
        if held {
            return Ok(None);
        }
        if self.is_taken_down_key(&key) {
            return Err(RegistryError::Tombstoned);
        }
        if sources.contains(&key) {
            return Err(RegistryError::BadBase("a video is not its own source"));
        }
        let depth = self.walk_sources(owner, sources)?;
        let depth = if sources.is_empty() {
            0
        } else {
            depth.saturating_add(1)
        };
        if u32::from(depth) > refs.chain_max_differences {
            return Err(RegistryError::BadBase(
                "the row of videos is too long: this version stands alone",
            ));
        }
        self.cold_bytes(sources, refs.read_budget(record.content_id.len))?;
        // The proof last: it hashes a symbol, the rest are lookups.
        let film = |e: crate::bud::film::FilmError| RegistryError::BadFilm(e);
        let cover = head.cover(record).map_err(film)?;
        let named = sources
            .iter()
            .filter_map(|s| self.objects.get(s).map(|e| &e.record.reference));
        check_sources(record, &cover, named).map_err(film)?;
        let storage = storage_fee_for_epochs(
            self.billed(record).user_physical_bytes,
            lifetime_epochs,
            &self.fees_now(),
        )
        .map_err(fee_error)?;
        let (extensions, shares) = self.source_shares(storage, sources, expires_at)?;
        let reference_share = shares
            .iter()
            .try_fold(0u64, |t, (_, fee)| t.checked_add(*fee))
            .ok_or(RegistryError::FeeOverflow)?;
        Ok(Some(AdmittedFilm {
            key,
            expires_at,
            depth,
            fees: MapFees {
                storage,
                extensions,
                reference_share,
            },
            shares,
        }))
    }

    /// What a video of storage fee `storage` pays for its sources: a tenth
    /// of that fee (`fees.reference_share_ppm`), split evenly, the remainder
    /// to the first. A source's part first buys it the life the video needs
    /// of it; what the part does not cover is paid on top, and what is left
    /// of it goes into the source's endowment. Returns the extensions' price
    /// and those rests.
    fn source_shares(
        &self,
        storage: u64,
        sources: &[ObjectKey],
        expires_at: u64,
    ) -> Result<SourceShares, RegistryError> {
        let extensions = self.extensions_fee(sources, expires_at)?;
        let Some(first) = sources.first() else {
            return Ok((0, Vec::new()));
        };
        let share = u64::try_from(
            u128::from(storage) * u128::from(self.params.fees.reference_share_ppm) / 1_000_000,
        )
        .map_err(|_| RegistryError::FeeOverflow)?;
        let n = sources.len() as u64;
        let each = share / n;
        let mut rests = Vec::with_capacity(sources.len());
        for source in sources {
            let part = if source == first {
                each + (share - each * n)
            } else {
                each
            };
            let own = self.base_extension_fee(source, expires_at)?;
            if part > own {
                rests.push((*source, part - own));
            }
        }
        Ok((extensions, rests))
    }

    /// What `RegisterFilm` costs `owner`, item by item: all zero when the
    /// same record already stands.
    ///
    /// # Errors
    ///
    /// Any refusal [`Self::register_film`] would give.
    pub fn film_fees(
        &self,
        owner: &Address,
        film: (&ObjectRecord, &[ObjectKey], &FilmHead),
        lifetime_epochs: u64,
    ) -> Result<MapFees, RegistryError> {
        Ok(self
            .admit_film(owner, film, self.epoch, lifetime_epochs)?
            .map(|a| a.fees)
            .unwrap_or_default())
    }

    /// The three fee items of a video of `object_len` bytes over `sources`,
    /// before its record exists: what a client is quoted. No admission rule
    /// is checked.
    ///
    /// # Errors
    ///
    /// [`RegistryError::FeeOverflow`] and the fee schedule's refusals.
    pub fn film_fee_items(
        &self,
        object_len: u64,
        sources: &[ObjectKey],
        lifetime_epochs: u64,
        class: Durability,
    ) -> Result<MapFees, RegistryError> {
        let expires_at = self
            .epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        let uneven = self.custody_rule_2().then(|| self.uneven_for(class));
        let profile = super::super::limits::Profile::P0;
        let storage = storage_fee_for_epochs(
            FeeRecord::from_layout(object_len, &profile, uneven.as_ref()).user_physical_bytes,
            lifetime_epochs,
            &self.fees_now(),
        )
        .map_err(fee_error)?;
        let (extensions, shares) = self.source_shares(storage, sources, expires_at)?;
        let reference_share = shares
            .iter()
            .try_fold(0u64, |t, (_, fee)| t.checked_add(*fee))
            .ok_or(RegistryError::FeeOverflow)?;
        Ok(MapFees {
            storage,
            extensions,
            reference_share,
        })
    }

    /// `RegisterFilm`: store a video, write its edges, extend what it leans
    /// on to its end and pay the sources their share. Every rule is checked
    /// first.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] for a record, a source or a cover the rules refuse.
    pub fn register_film(
        &mut self,
        owner: Address,
        record: ObjectRecord,
        sources: &[ObjectKey],
        head: &FilmHead,
        epoch: u64,
        lifetime_epochs: u64,
    ) -> Result<Registered, RegistryError> {
        let film = (&record, sources, head);
        let Some(admitted) = self.admit_film(&owner, film, epoch, lifetime_epochs)? else {
            let (key, _) = self.map_key(&owner, &record)?;
            return Ok(Registered::Deduplicated(key));
        };
        let AdmittedFilm {
            key,
            expires_at,
            depth,
            fees,
            shares,
        } = admitted;
        let fee_record = self.billed(&record);
        let endowment = ObjectEndowment::new(fee_record, split_storage_fee(fees.storage));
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
        for source in sources {
            self.base_deps.entry(*source).or_default().insert(key);
        }
        for source in self.ending_before(sources, expires_at) {
            self.bond_base_lifetime(&source, expires_at);
        }
        for (source, fee) in shares {
            self.deposit_fee(&source, fee);
        }
        if !sources.is_empty() {
            self.maps.insert(
                key,
                MapEntry {
                    bases: sources.to_vec(),
                    parts: Vec::new(),
                    depth,
                },
            );
        }
        Ok(Registered::New(key))
    }

    /// What a writer asks before it leans a video on `key`: its content's
    /// name, the row of videos it stands on, the bytes a cold reader fetches
    /// for it, and whether another account may name it now. All from
    /// records; no object is opened.
    pub(super) fn standing_of(&self, key: &ObjectKey) -> Option<serde_json::Value> {
        let name = self.objects.get(key)?.record.reference.name?;
        let row = if self.is_film(key) {
            self.maps.get(key).map_or(0, |m| m.depth)
        } else {
            0
        };
        // No owner is the zero address, so this holds it to a stranger's rules.
        let may = self.walk_sources(&[0; 32], &[*key]).is_ok();
        Some(serde_json::json!({
            "name": hex::encode(name),
            "row": row,
            "cold_bytes": self.cold_bytes(&[*key], u64::MAX).ok(),
            "may_be_source": may,
        }))
    }

    /// One answer of `bud_storageFindBase` by traces: `None` for an object
    /// no video of another account may lean on now.
    #[must_use]
    pub fn source_candidate(&self, key: &ObjectKey) -> Option<serde_json::Value> {
        let entry = self.objects.get(key)?;
        let film = self.standing_of(key)?;
        let stands = film.get("may_be_source") == Some(&serde_json::Value::Bool(true));
        (stands && !self.takedowns.contains(&entry.record.content_id.digest)).then(|| {
            serde_json::json!({
                "object": hex::encode(key),
                "content_len": entry.record.content_id.len,
                "object_len": entry.record.object_len,
                "expires_at": entry.expires_at,
                "dependents": self.dependents(key),
                "film": film,
            })
        })
    }

    /// `bud_storageFindRoot`: the live public contents called `name`, at
    /// most `FIND_BASE_LIMIT`. More than one may be; only the content that
    /// opens the video is its source.
    #[must_use]
    pub fn find_root(&self, name: &crate::bud::film::FilmName) -> Vec<ObjectKey> {
        self.local
            .names
            .get(name)
            .into_iter()
            .flatten()
            .filter(|key| {
                self.objects.get(*key).is_some_and(|e| {
                    e.custody_confirmed && !self.takedowns.contains(&e.record.content_id.digest)
                }) && !self.retiring.contains(*key)
            })
            .take(FIND_BASE_LIMIT)
            .copied()
            .collect()
    }
}
