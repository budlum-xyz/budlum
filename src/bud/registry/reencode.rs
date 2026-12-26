//! The network that makes itself smaller (`ReencodeObject`).
//!
//! A content that came later may make an older one shorter: the original of
//! a document, the large copy of a photograph, the next version of a
//! package. Anyone may store a public object again as a shorter QR video of
//! the same content id and propose it for the object that stands.
//!
//! 1. **Proposal.** The shorter object is registered and placed like any
//!    other, at its proposer's cost. The proposal locks a bond of
//!    `reencode.bond_x` times that object's storage fee.
//! 2. **Committee.** The next epoch's seed draws `committee_size` Full
//!    holders in at least `committee_domains` consensus domains. Each opens
//!    the new object with the machine beside its node and compares the
//!    content. `committee_quorum` votes for it and none against accept it;
//!    a vote is due within `challenge_epochs`.
//! 3. **Probation.** For `probation_epochs` both objects stand and the old
//!    one still answers under its key. A challenge draws a second committee.
//!    `committee_quorum` votes against, or the loss of the new object, end
//!    the attempt: the old object was never touched, and a proven fault
//!    burns the bond.
//! 4. **Settlement.** The new object takes the old one's owner, NFTs,
//!    dependents and lifetime. What the old one had not spent, less what the
//!    new one needs to live as long, is the gain: `split_ppm` of it goes to
//!    the object's lifetime, to the proposer and to the Network Security
//!    Pool.
//!
//! The chain never opens an object here. It counts votes.

use super::*;

const COMMITTEE_TAG: &[u8] = b"BDLM_BUD_REENCODE_COMMITTEE_V1";
const ESCROW_TAG: &[u8] = b"BDLM_BUD_REENCODE_ESCROW_V1";
/// Proposals the network looks at together.
const MAX_PENDING: usize = 4_096;
/// Proposals one account has open.
const MAX_PER_PROPOSER: usize = 256;
/// Objects below this are not worth a committee.
const LEAST_REENCODED: u64 = 64 * 1024;
/// Epochs an offered video outlives its proposal: its placement and its
/// acknowledgements come first.
const OFFER_MARGIN_EPOCHS: u64 = 128;
/// Proposals one epoch step settles.
const SETTLED_PER_EPOCH: usize = 256;

/// The keyless account the bonds are locked in.
#[must_use]
pub fn reencode_account() -> Address {
    hash_fields_bytes(&[ESCROW_TAG])
}

/// Where a proposal stands.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ReencodeStage {
    /// The committee is drawn with the next epoch's seed, or votes until
    /// the epoch `due`.
    Voting,
    /// Accepted: both objects stand until the epoch `due`.
    Probation,
    /// Accepted, then challenged by this account with this deposit: a
    /// second committee votes until the epoch `due`.
    Challenged {
        /// Who challenged it.
        by: Address,
        /// The atoms it locked.
        deposit: u64,
        /// The epoch probation ends in, when it stands.
        probation_ends: u64,
    },
}

/// One proposal to replace an object by a shorter one.
///
/// Convenience: what `reencoding` returns; `src/network/film_duty.rs` reads
/// it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReencodeRecord {
    /// The shorter object of the same content.
    pub new: ObjectKey,
    /// Who proposed it.
    pub proposer: Address,
    /// The atoms the proposer locked.
    pub bond: u64,
    /// The epoch the running stage began in.
    pub since: u64,
    /// The epoch the running stage ends in.
    pub due: u64,
    /// The stage.
    pub stage: ReencodeStage,
    /// The members that vote in the running stage, ascending; empty until
    /// they are drawn.
    pub committee: Vec<Address>,
    /// Who opened the new object and found the content.
    pub yes: BTreeSet<Address>,
    /// Who did not find it.
    pub no: BTreeSet<Address>,
}

impl ReencodeRecord {
    /// Whether votes are taken now.
    #[must_use]
    pub const fn votes(&self) -> bool {
        !matches!(self.stage, ReencodeStage::Probation)
    }

    fn encoded(&self) -> Vec<u8> {
        let mut out = self.new.to_vec();
        out.extend_from_slice(&self.proposer);
        for n in [self.bond, self.since, self.due] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        match &self.stage {
            ReencodeStage::Voting => out.push(0),
            ReencodeStage::Probation => out.push(1),
            ReencodeStage::Challenged {
                by,
                deposit,
                probation_ends,
            } => {
                out.push(2);
                out.extend_from_slice(by);
                out.extend_from_slice(&deposit.to_le_bytes());
                out.extend_from_slice(&probation_ends.to_le_bytes());
            }
        }
        for members in [
            self.committee.iter().collect::<Vec<_>>(),
            self.yes.iter().collect(),
            self.no.iter().collect(),
        ] {
            out.extend_from_slice(&(members.len() as u64).to_le_bytes());
            members.iter().for_each(|m| out.extend_from_slice(*m));
        }
        out
    }
}

/// Atoms leaving the bonds' account: to an account, or burned.
///
/// Convenience: what `take_bonds` returns; `src/core/account.rs` pays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BondOut {
    /// Who gets them; nobody when they are burned.
    pub to: Option<Address>,
    /// How many.
    pub atoms: u64,
}

/// The proposals and what they still pay out.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReencodeBook {
    /// Proposals by the object they would replace.
    #[serde(with = "crate::core::map_keys")]
    pub(super) pending: BTreeMap<ObjectKey, ReencodeRecord>,
    /// Sealed objects their owners wrote again, by the old object.
    #[serde(with = "crate::core::map_keys")]
    pub(super) sealed: BTreeMap<ObjectKey, super::reencode_sealed::SealedReencode>,
    /// Bonds the last step let go.
    pub(super) out: Vec<BondOut>,
}

impl ReencodeBook {
    pub(super) fn digest(&self) -> [u8; 32] {
        let mut acc = hash_fields_bytes(&[REGISTRY_TAG, b"reencode"]);
        for (old, rec) in &self.pending {
            acc = hash_fields_bytes(&[&acc, b"proposal", old, &rec.encoded()]);
        }
        for o in &self.out {
            acc = hash_fields_bytes(&[
                &acc,
                b"out",
                &[u8::from(o.to.is_some())],
                &o.to.unwrap_or_default(),
                &o.atoms.to_le_bytes(),
            ]);
        }
        self.sealed_digest(acc)
    }

    fn pay(&mut self, to: Option<Address>, atoms: u64) {
        if atoms > 0 {
            self.out.push(BondOut { to, atoms });
        }
    }
}

/// What a proposal locks and what its object would save now.
///
/// Convenience: what `reencode_quote` returns; `src/bud/tx.rs` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReencodeQuote {
    /// The bond.
    pub bond: u64,
    /// What the old object has not spent, less what the new one needs to
    /// live as long.
    pub gain: u64,
}

/// What offering a shorter video costs its proposer.
///
/// Convenience: what `reencode_offer` takes; `src/network/film_duty.rs` makes
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReencodeOffer {
    /// How long the video is registered for: every stage and a margin.
    pub lifetime_epochs: u64,
    /// What its registration costs.
    pub fee: u64,
}

const fn bad(why: &'static str) -> RegistryError {
    RegistryError::Reencode(why)
}

impl BudRegistry {
    /// The proposal open for `old`.
    #[must_use]
    pub fn reencoding(&self, old: &ObjectKey) -> Option<&ReencodeRecord> {
        self.reencode.pending.get(old)
    }

    /// The objects `member` still owes a vote on, with the shorter object
    /// each vote is about.
    #[must_use]
    pub fn reencode_votes_due(&self, member: &Address) -> Vec<(ObjectKey, ObjectKey)> {
        self.reencode
            .pending
            .iter()
            .filter(|(_, r)| {
                r.votes()
                    && r.due >= self.epoch
                    && r.committee.binary_search(member).is_ok()
                    && !r.yes.contains(member)
                    && !r.no.contains(member)
            })
            .map(|(old, r)| (*old, r.new))
            .collect()
    }

    /// Whether `key` is one of the two objects of an open proposal.
    pub(super) fn reencodes(&self, key: &ObjectKey) -> bool {
        self.reencode.pending.contains_key(key)
            || self.reencode.pending.values().any(|r| r.new == *key)
    }

    /// Whether `new` may stand where `old` does: the same public content in
    /// fewer bytes, and nothing on `old` that only its own bytes carry.
    fn may_take_over(&self, old: &ObjectKey, new: &ObjectKey) -> Result<(), RegistryError> {
        let (Some(a), Some(b)) = (self.objects.get(old), self.objects.get(new)) else {
            return Err(RegistryError::UnknownObject);
        };
        if a.record.content_id.kind != ContentIdKind::Public
            || a.record.content_id != b.record.content_id
            || a.record.reference.name.is_none()
            || a.record.reference.name != b.record.reference.name
        {
            return Err(bad("not the same public content"));
        }
        if b.record.codec != bud_codec::QRV {
            return Err(bad("the shorter object is a QR video"));
        }
        if b.record.object_len >= a.record.object_len {
            return Err(bad("it is not shorter"));
        }
        if a.record.class != b.record.class {
            return Err(bad("another durability class"));
        }
        for key in [old, new] {
            if self.is_retiring(key)
                || self.replacements.contains_key(key)
                || self.volume(key).is_some()
                || self.is_map(key)
                || self.part_of.contains_key(key)
                || self.outer(key).is_some()
            {
                return Err(bad("the object is moving or is no single content"));
            }
            self.refuse_parity(key)?;
            self.refuse_if_sale_locked(key, self.epoch)?;
        }
        if a.record.reference.no_base {
            return Err(bad("the owner refuses dependents"));
        }
        if !a.custody_confirmed || !b.custody_stands() {
            return Err(bad("both objects are placed and whole"));
        }
        if self.takedowns.contains(&a.record.content_id.digest) {
            return Err(RegistryError::TakenDown);
        }
        // What the shorter one leans on must not stand on the old one.
        let below = |key: &ObjectKey| {
            let mut seen = BTreeSet::new();
            let mut stack = vec![*key];
            while let Some(k) = stack.pop() {
                if let Some(entry) = self.maps.get(&k) {
                    for base in &entry.bases {
                        if seen.insert(*base) {
                            stack.push(*base);
                        }
                    }
                }
            }
            seen
        };
        if below(new).contains(old) {
            return Err(bad("the shorter object leans on the one it replaces"));
        }
        if let Some(deps) = self.base_deps.get(old).filter(|d| !d.is_empty()) {
            // A delta or a map reads the old object's own bytes; a video
            // only asks for the content.
            if deps.iter().any(|d| {
                self.is_map(d)
                    || self
                        .objects
                        .get(d)
                        .is_none_or(|e| e.record.reference.base.is_some())
            }) {
                return Err(bad("a delta or a map stands on the object"));
            }
            // Their rows and what a cold reader fetches do not grow.
            let row = |k: &ObjectKey| self.maps.get(k).map_or(0, |m| m.depth);
            let cold = |k: &ObjectKey| self.cold_bytes(&[*k], u64::MAX);
            if row(new) > row(old) || cold(new)? > cold(old)? {
                return Err(bad("the videos on the object would read further"));
            }
        }
        Ok(())
    }

    /// What `old` has not spent, less the price of `new` living as long.
    fn gain(&self, old: &ObjectKey, new: &ObjectKey) -> Result<u64, RegistryError> {
        let entry = self.objects.get(old).ok_or(RegistryError::UnknownObject)?;
        let extension = self.extensions_fee(&[*new], entry.expires_at)?;
        Ok(self.unspent(entry).saturating_sub(extension))
    }

    /// What proposing `new` for `old` locks, and what it would gain today.
    ///
    /// # Errors
    ///
    /// Any refusal [`Self::reencode_object`] gives.
    pub fn reencode_quote(
        &self,
        proposer: &Address,
        old: &ObjectKey,
        new: &ObjectKey,
    ) -> Result<ReencodeQuote, RegistryError> {
        if !self.params.qrv_rule_1_at(self.epoch) {
            return Err(RegistryError::CodecNotOpen(bud_codec::QRV));
        }
        if self.reencodes(old) || self.reencodes(new) {
            return Err(bad("a proposal for the object is open"));
        }
        let open = self.reencode.pending.values();
        if self.reencode.pending.len() >= MAX_PENDING
            || open.filter(|r| r.proposer == *proposer).count() >= MAX_PER_PROPOSER
        {
            return Err(bad("too many proposals are open"));
        }
        self.may_take_over(old, new)?;
        let b = self.objects.get(new).ok_or(RegistryError::UnknownObject)?;
        if b.owner != *proposer {
            return Err(RegistryError::NotAuthorized);
        }
        let rules = &self.params.reencode;
        let until = self.epoch.saturating_add(self.reencode_span());
        let ends = |k: &ObjectKey| self.objects.get(k).map_or(0, |e| e.expires_at);
        if ends(old) <= until || ends(new) <= until {
            return Err(bad("an object ends before the proposal is settled"));
        }
        let gain = self.gain(old, new)?;
        if gain == 0 {
            return Err(bad("nothing is gained"));
        }
        let fee = storage_fee_for_epochs(
            self.billed(&b.record).user_physical_bytes,
            b.expires_at.saturating_sub(self.epoch),
            &self.fees_now(),
        )
        .map_err(fee_error)?;
        let bond = fee
            .checked_mul(u64::from(rules.bond_x))
            .ok_or(RegistryError::FeeOverflow)?;
        Ok(ReencodeQuote { bond, gain })
    }

    /// Epochs a proposal may take with every stage at its longest: a vote,
    /// the probation and one more vote.
    fn reencode_span(&self) -> u64 {
        let rules = &self.params.reencode;
        rules
            .challenge_epochs
            .saturating_mul(2)
            .saturating_add(rules.probation_epochs)
            .saturating_add(2)
    }

    /// The next public object after `after` a shorter video could stand for,
    /// looking at no more than `most` objects, and where the look ended:
    /// `None` at the end of the registry.
    #[must_use]
    pub fn next_to_reencode(
        &self,
        after: Option<&ObjectKey>,
        most: usize,
    ) -> (Option<ObjectKey>, Option<ObjectKey>) {
        use std::ops::Bound;
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut last = None;
        for (key, entry) in self
            .objects
            .range::<ObjectKey, _>((from, Bound::Unbounded))
            .take(most)
        {
            last = Some(*key);
            let reference = &entry.record.reference;
            let fits = entry.record.content_id.kind == ContentIdKind::Public
                && reference.name.is_some()
                && !reference.no_base
                && entry.record.content_id.len <= crate::bud::film::MAX_FILM_CONTENT
                && entry.record.object_len >= LEAST_REENCODED
                && entry.custody_confirmed
                && entry.expires_at > self.epoch.saturating_add(self.reencode_span());
            if fits
                && !self.is_retiring(key)
                && !self.reencodes(key)
                && !self.is_map(key)
                && self.volume(key).is_none()
                && !self.part_of.contains_key(key)
                && self.outer(key).is_none()
                && self.outer_of(key).is_none()
            {
                return (Some(*key), last);
            }
        }
        (None, last)
    }

    /// What a video of `len` bytes over `sources` would cost its proposer
    /// and bring it, when it stands for `old`: nothing when the proposer's
    /// part of the gain does not cover the registration.
    #[must_use]
    pub fn reencode_offer(
        &self,
        old: &ObjectKey,
        len: u64,
        sources: &[ObjectKey],
    ) -> Option<ReencodeOffer> {
        let entry = self.objects.get(old)?;
        let lifetime_epochs = self.reencode_span().saturating_add(OFFER_MARGIN_EPOCHS);
        let rest = entry
            .expires_at
            .checked_sub(self.epoch.checked_add(lifetime_epochs)?)?;
        let class = entry.record.class;
        let price = |epochs| {
            self.film_fee_items(len, sources, epochs, class)
                .and_then(|items| items.total())
                .ok()
        };
        let fee = price(lifetime_epochs)?;
        let later = if rest == 0 { 0 } else { price(rest)? };
        let gain = self.unspent(entry).saturating_sub(later);
        let [_, share, _] = self.params.reencode.split_ppm;
        let part = u128::from(gain) * u128::from(share) / 1_000_000;
        (part > u128::from(fee)).then_some(ReencodeOffer {
            lifetime_epochs,
            fee,
        })
    }

    /// What `key` leans on: the objects a reader opens before it.
    #[must_use]
    pub fn stands_on(&self, key: &ObjectKey) -> Vec<ObjectKey> {
        self.bases_of(key)
    }

    /// `ReencodeObject`: propose `new`, an object of the signer, for `old`.
    /// Returns the bond the executor locks.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Reencode`] naming the rule, and the refusals of the
    /// objects themselves.
    pub fn reencode_object(
        &mut self,
        proposer: Address,
        old: &ObjectKey,
        new: &ObjectKey,
    ) -> Result<u64, RegistryError> {
        let bond = self.reencode_quote(&proposer, old, new)?.bond;
        let epoch = self.epoch;
        self.reencode.pending.insert(
            *old,
            ReencodeRecord {
                new: *new,
                proposer,
                bond,
                since: epoch,
                due: epoch.saturating_add(self.params.reencode.challenge_epochs),
                stage: ReencodeStage::Voting,
                committee: Vec::new(),
                yes: BTreeSet::new(),
                no: BTreeSet::new(),
            },
        );
        Ok(bond)
    }

    /// `VoteReencode`: a member of the running committee says whether the
    /// new object opens as the content.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Reencode`] and [`RegistryError::NotAuthorized`].
    pub fn vote_reencode(
        &mut self,
        member: &Address,
        old: &ObjectKey,
        new: &ObjectKey,
        accept: bool,
    ) -> Result<(), RegistryError> {
        let rules = self.params.reencode;
        let epoch = self.epoch;
        let rec = self
            .reencode
            .pending
            .get_mut(old)
            .filter(|r| r.new == *new && r.votes() && r.due >= epoch)
            .ok_or(bad("no vote is open on the object"))?;
        if rec.committee.binary_search(member).is_err() {
            return Err(RegistryError::NotAuthorized);
        }
        if rec.yes.contains(member) || rec.no.contains(member) {
            return Err(bad("the member voted"));
        }
        if accept {
            rec.yes.insert(*member);
        } else {
            rec.no.insert(*member);
        }
        let quorum = rules.committee_quorum as usize;
        let against = rec.no.len() >= quorum;
        let accepted = rec.no.is_empty() && rec.yes.len() >= quorum;
        match rec.stage.clone() {
            _ if against => self.end_attempt(old, true),
            ReencodeStage::Voting if accepted => {
                rec.stage = ReencodeStage::Probation;
                rec.since = epoch;
                rec.due = epoch.saturating_add(rules.probation_epochs);
                rec.committee.clear();
                rec.yes.clear();
                rec.no.clear();
            }
            // One vote against ends the first round, bond returned: a
            // disagreement is no proof of a fault.
            ReencodeStage::Voting
                if !rec.no.is_empty() && rec.yes.len() + rec.no.len() >= quorum =>
            {
                self.end_attempt(old, false);
            }
            ReencodeStage::Challenged {
                deposit,
                probation_ends,
                ..
            } if accepted => {
                rec.stage = ReencodeStage::Probation;
                rec.since = epoch;
                rec.due = probation_ends.max(epoch.saturating_add(1));
                rec.committee.clear();
                rec.yes.clear();
                rec.no.clear();
                // A challenge without a fault costs its deposit.
                self.reencode.pay(None, deposit);
            }
            _ => {}
        }
        Ok(())
    }

    /// `ChallengeReencode`: say that an accepted object does not open. A
    /// second committee looks. Returns the deposit the executor locks: half
    /// the bond.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Reencode`] when the object is not on probation.
    pub fn challenge_reencode(
        &mut self,
        by: Address,
        old: &ObjectKey,
    ) -> Result<u64, RegistryError> {
        let deposit = self.challenge_deposit(old)?;
        let (epoch, wait) = (self.epoch, self.params.reencode.challenge_epochs);
        if let Some(rec) = self.reencode.pending.get_mut(old) {
            rec.stage = ReencodeStage::Challenged {
                by,
                deposit,
                probation_ends: rec.due,
            };
            rec.since = epoch;
            rec.due = epoch.saturating_add(wait);
        }
        Ok(deposit)
    }

    /// What a challenge of `old`'s proposal locks.
    ///
    /// # Errors
    ///
    /// As [`Self::challenge_reencode`].
    pub fn challenge_deposit(&self, old: &ObjectKey) -> Result<u64, RegistryError> {
        self.reencoding(old)
            .filter(|r| !r.votes() && r.due > self.epoch)
            .map(|r| (r.bond / 2).max(1))
            .ok_or(bad("the object is not on probation"))
    }

    /// End a proposal without a replacement. The old object was never
    /// touched, so nothing is restored: it goes on. `fault` burns the bond
    /// and gives a challenger its deposit back; without one the deposit is
    /// returned too, since nobody proved anything.
    fn end_attempt(&mut self, old: &ObjectKey, fault: bool) {
        let Some(rec) = self.reencode.pending.remove(old) else {
            return;
        };
        self.reencode
            .pay((!fault).then_some(rec.proposer), rec.bond);
        if let ReencodeStage::Challenged { by, deposit, .. } = rec.stage {
            self.reencode.pay(Some(by), deposit);
        }
    }

    /// The Full holders that look at `old`'s proposal: the first in a draw by
    /// the epoch's seed, one of each of `committee_domains` domains before
    /// anyone else. None when the network has too few.
    fn draw_committee(&self, old: &ObjectKey, rec: &ReencodeRecord) -> Vec<Address> {
        let rules = &self.params.reencode;
        let owner = self.objects.get(old).map(|e| e.owner);
        let mut drawn: Vec<([u8; 32], &super::super::placement::Holder)> = self
            .directory
            .holders()
            .iter()
            .filter(|h| {
                h.class == Class::Full && h.address != rec.proposer && Some(h.address) != owner
            })
            .map(|h| {
                let score = hash_fields_bytes(&[
                    COMMITTEE_TAG,
                    &self.selection_seed,
                    old,
                    &rec.new,
                    &rec.since.to_le_bytes(),
                    &h.address,
                ]);
                (score, h)
            })
            .collect();
        drawn.sort_unstable_by_key(|(score, h)| (*score, h.address));
        let (size, spread) = (
            rules.committee_size as usize,
            rules.committee_domains as usize,
        );
        let mut domains = BTreeSet::new();
        let mut seats: BTreeSet<Address> = BTreeSet::new();
        for (_, h) in &drawn {
            if domains.len() < spread && domains.insert(h.domain) {
                seats.insert(h.address);
            }
        }
        if domains.len() < spread {
            return Vec::new();
        }
        for (_, h) in &drawn {
            if seats.len() >= size {
                break;
            }
            seats.insert(h.address);
        }
        if seats.len() < size {
            return Vec::new();
        }
        seats.into_iter().collect()
    }

    /// The epoch step: draw waiting committees, end what ran out and settle
    /// what stood its probation.
    pub(super) fn step_reencodings(&mut self, epoch: u64) {
        self.step_sealed_reencodings(epoch);
        let keys: Vec<ObjectKey> = self.reencode.pending.keys().copied().collect();
        let mut settled = 0;
        for old in keys {
            let Some(rec) = self.reencode.pending.get(&old).cloned() else {
                continue;
            };
            let accepted = !matches!(rec.stage, ReencodeStage::Voting);
            let stands = self
                .objects
                .get(&rec.new)
                .is_some_and(|e| e.custody_confirmed);
            if !self.objects.contains_key(&old) || !stands {
                // An accepted object that is gone while the old one stands
                // is a fault nobody has to vote on.
                let fault = accepted && !stands && self.objects.contains_key(&old);
                self.end_attempt(&old, fault);
                continue;
            }
            if rec.votes() && rec.due < epoch {
                self.end_attempt(&old, false);
            } else if rec.votes() && rec.committee.is_empty() && rec.since < epoch {
                let committee = self.draw_committee(&old, &rec);
                if let Some(r) = self.reencode.pending.get_mut(&old) {
                    r.committee = committee;
                }
            } else if !rec.votes() && rec.due <= epoch && settled < SETTLED_PER_EPOCH {
                settled += 1;
                self.settle_reencoding(&old, &rec, epoch);
            }
        }
    }

    /// The longest time `atoms` buy `key` and what it leans on beyond its
    /// end, and what that costs.
    fn time_for(&self, key: &ObjectKey, atoms: u64) -> (u64, u64) {
        let ends = self.objects.get(key).map_or(0, |e| e.expires_at);
        let price = |extra: u64| {
            ends.checked_add(extra)
                .and_then(|until| self.extensions_fee(&[*key], until).ok())
                .filter(|fee| *fee <= atoms)
        };
        let (mut low, mut cost, mut step) = (0u64, 0u64, 1u64 << 40);
        while step > 0 {
            if let Some(fee) = low.checked_add(step).and_then(price) {
                low += step;
                cost = fee;
            }
            step >>= 1;
        }
        (low, cost)
    }

    /// The new object stands where the old one did.
    fn settle_reencoding(&mut self, old: &ObjectKey, rec: &ReencodeRecord, epoch: u64) {
        let new = rec.new;
        let gain = self
            .may_take_over(old, &new)
            .and_then(|()| self.gain(old, &new))
            .unwrap_or(0);
        if gain == 0 {
            // Something on either object changed: the old one stays.
            self.end_attempt(old, false);
            return;
        }
        self.reencode.pending.remove(old);
        self.reencode.pay(Some(rec.proposer), rec.bond);

        // The unspent balance leaves the old object before it goes.
        self.close_stream(old);
        let Some(was) = self.objects.get_mut(old) else {
            return;
        };
        let mut pot = std::mem::take(&mut was.endowment.remaining_balance);
        let references = std::mem::take(&mut was.references);
        let (owner, ends) = (was.owner, was.expires_at);
        let (content, old_len) = (was.record.content_id, was.record.object_len);

        // Who stood on it stands on the new one.
        if let Some(deps) = self.base_deps.remove(old) {
            for dep in &deps {
                if let Some(entry) = self.maps.get_mut(dep) {
                    for base in &mut entry.bases {
                        if base == old {
                            *base = new;
                        }
                    }
                }
            }
            self.base_deps.entry(new).or_default().extend(deps);
        }
        for nft in &references {
            if let Some(place) = self.nfts.get_mut(nft) {
                place.0 = new;
            }
        }
        for (id, view) in &mut self.paid_views {
            if view.object == *old {
                view.object = new;
                self.local
                    .paid_views_by_object
                    .entry(new)
                    .or_default()
                    .insert(*id);
            }
        }
        self.drop_object(old, epoch, TombstoneKind::Expired);
        // The key answers with the new object, not with a tombstone.
        self.tombstones.remove(old);
        self.public_index.admit(content.digest, new);
        let new_len = self.objects.get(&new).map_or(0, |e| e.record.object_len);
        if let Some(entry) = self.objects.get_mut(&new) {
            entry.owner = owner;
            entry.references.extend(references);
        }
        self.replacements.insert(
            *old,
            Replacement {
                new,
                proposer: rec.proposer,
                content,
                old_object_len: old_len,
                new_object_len: new_len,
                proposed_at: rec.since,
                finalized: true,
            },
        );
        // Keys that already led to the old object lead on in one step.
        for r in self.replacements.values_mut() {
            if r.new == *old {
                r.new = new;
            }
        }

        // It lives as long as the old one was paid for.
        let price = self.extensions_fee(&[new], ends).unwrap_or(0);
        self.extend_all(&new, ends);
        pot = pot.saturating_sub(price);
        // What is left is the gain.
        let part =
            |ppm: u32| u64::try_from(u128::from(pot) * u128::from(ppm) / 1_000_000).unwrap_or(pot);
        let [life, proposer, _] = self.params.reencode.split_ppm;
        let (life, proposer) = (part(life), part(proposer));
        let (extra, cost) = self.time_for(&new, life);
        if extra > 0 {
            let until = self
                .objects
                .get(&new)
                .map_or(0, |e| e.expires_at)
                .saturating_add(extra);
            self.extend_all(&new, until);
        }
        // Too little for one more epoch still pays the holders.
        self.endow(&new, life.saturating_sub(cost));
        self.give_back(rec.proposer, proposer);
        self.pay_pool(pot.saturating_sub(life).saturating_sub(proposer));
    }

    /// Extend `key`, and what it leans on, to `until`.
    fn extend_all(&mut self, key: &ObjectKey, until: u64) {
        for k in self.ending_before(&[*key], until) {
            self.bond_base_lifetime(&k, until);
        }
    }

    /// Put atoms the endowment account already holds into `key`'s balance.
    fn endow(&mut self, key: &ObjectKey, atoms: u64) {
        if atoms == 0 {
            return;
        }
        self.close_stream(key);
        if let Some(entry) = self.objects.get_mut(key) {
            let e = &mut entry.endowment;
            e.remaining_balance = e.remaining_balance.saturating_add(atoms);
            e.total_deposited = e.total_deposited.saturating_add(atoms);
        }
        self.open_stream(key);
    }

    /// The bonds the last step let go, taken once.
    pub fn take_bonds(&mut self) -> Vec<BondOut> {
        std::mem::take(&mut self.reencode.out)
    }
}
