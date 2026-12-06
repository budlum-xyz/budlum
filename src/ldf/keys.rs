//! Signing-lane consensus keys (7.3.8): registration, ordinary era
//! handover, emergency handover, root veto and seat suspension.
//!
//! - Registration needs an ownership proof with management leaf 0, and
//!   only leaf 0.
//! - An ordinary handover carries the old key's leaf-1 authorisation and the
//!   new key's leaf-0 ownership proof, and must enter the ledger at least
//!   `KeyChangeDelayEpochs` before the era ends. The account's root key may
//!   veto it during the delay.
//! - An emergency handover (key leak) is authorised by the account's root
//!   key and takes effect `EmergencyKeyDelayEpochs` later; from that height
//!   on the old era's remaining leaves are invalid.
//! - An era that ends without a handover suspends the seat: no slash, no
//!   reward.
//!
//! The root key's signature is checked by the account path
//! (`src/crypto/auth_policy.rs`); this registry receives its verdict.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (docs/pq/LDF_DESIGN.md section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::params::{LaneParam, LaneParams};
use super::vote::VoterKey;
use super::LdfError;
use budlum_bpqs::{leaf_map, Profile, PublicKey as BpqsPublicKey, Signature};

/// The BPQS-2 profile of a scheme id. Only the four registered profiles
/// resolve; unit tests also accept the small test profiles (`0xFF03` to
/// `0xFF0A`) so that whole certificates can be built quickly.
///
/// # Errors
///
/// [`LdfError::Bpqs`] for any other id.
pub fn resolve_profile(scheme: u16) -> Result<Profile, LdfError> {
    match Profile::from_scheme_id(scheme) {
        Ok(p) => Ok(p),
        #[cfg(test)]
        Err(_) if (0xFF03..=0xFF0A).contains(&scheme) => {
            Profile::test_only(u32::from(scheme & 0xFF)).map_err(LdfError::Bpqs)
        }
        Err(e) => Err(LdfError::Bpqs(e)),
    }
}

/// A registered BPQS-2 consensus key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusKey {
    /// BPQS-2 scheme id (profile).
    pub scheme: u16,
    /// `PK.seed`.
    pub pk_seed: [u8; 32],
    /// `PK.root`.
    pub pk_root: [u8; 32],
    /// Era number.
    pub era: u32,
    /// The era's first height.
    pub era_start: u64,
}

impl ConsensusKey {
    /// The key as the vote verifier needs it.
    ///
    /// # Errors
    ///
    /// [`LdfError::Bpqs`] for an unknown profile or malformed key.
    pub fn voter_key(&self) -> Result<VoterKey, LdfError> {
        Ok(VoterKey {
            profile: self.profile()?,
            pk: self.public_key(),
            era: self.era,
            era_start: self.era_start,
        })
    }

    /// The BPQS-2 public key.
    #[must_use]
    pub const fn public_key(&self) -> BpqsPublicKey {
        BpqsPublicKey {
            pk_seed: self.pk_seed,
            pk_root: self.pk_root,
        }
    }

    /// Whether `other` is the same key (scheme and public key).
    #[must_use]
    pub fn same_key(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.pk_seed == other.pk_seed
            && self.pk_root == other.pk_root
    }

    /// Build from a profile and a public key.
    #[must_use]
    pub fn new(profile: Profile, pk: BpqsPublicKey, era: u32, era_start: u64) -> Self {
        Self {
            scheme: profile.scheme_id(),
            pk_seed: pk.pk_seed,
            pk_root: pk.pk_root,
            era,
            era_start,
        }
    }

    fn profile(&self) -> Result<Profile, LdfError> {
        resolve_profile(self.scheme)
    }

    /// The first height after the era: whole epochs that fit the tree.
    ///
    /// # Errors
    ///
    /// [`LdfError::Bpqs`] for an unknown profile.
    pub fn era_end(&self, epoch_len: u64) -> Result<u64, LdfError> {
        Ok(self
            .era_start
            .saturating_add(leaf_map::validator_era_heights(self.profile()?, epoch_len)))
    }
}

/// The kind of a pending handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandoverKind {
    /// Authorised by the old key's handover leaf.
    Ordinary,
    /// Authorised by the account's root key after a leak.
    Emergency,
}

/// A handover waiting for its epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHandover {
    /// The next key.
    pub next: ConsensusKey,
    /// Ordinary or emergency.
    pub kind: HandoverKind,
    /// The epoch it entered the ledger.
    pub recorded_epoch: u64,
    /// The epoch it takes effect.
    pub effective_epoch: u64,
}

/// One validator's key record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRecord {
    /// The current key.
    pub current: ConsensusKey,
    /// A pending handover.
    pub pending: Option<PendingHandover>,
    /// The seat is suspended: the era ended without a handover.
    pub suspended: bool,
}

/// The signing lane's key registry. Ordered: consensus data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRegistry {
    #[serde(with = "crate::core::map_keys")]
    records: BTreeMap<[u8; 32], KeyRecord>,
}

fn decode(key: &ConsensusKey) -> Result<(Profile, BpqsPublicKey), LdfError> {
    Ok((key.profile()?, key.public_key()))
}

fn check_ownership(key: &ConsensusKey, proof: &[u8]) -> Result<(), LdfError> {
    let (profile, pk) = decode(key)?;
    let sig = Signature::from_bytes(profile, proof).map_err(LdfError::Bpqs)?;
    if sig.leaf != leaf_map::OWNERSHIP_LEAF {
        return Err(LdfError::Keys("an ownership proof uses leaf 0 only"));
    }
    budlum_bpqs::verify_ownership(profile, key.era, &pk, &sig).map_err(LdfError::Bpqs)
}

impl KeyRegistry {
    /// A validator's record.
    #[must_use]
    pub fn record(&self, id: &[u8; 32]) -> Option<&KeyRecord> {
        self.records.get(id)
    }

    /// Register a validator's first key with its leaf-0 ownership proof.
    ///
    /// # Errors
    ///
    /// [`LdfError::Keys`] for a known validator; the BPQS-2 errors of the
    /// proof.
    pub fn register(
        &mut self,
        id: [u8; 32],
        key: ConsensusKey,
        ownership_proof: &[u8],
    ) -> Result<(), LdfError> {
        if self.records.contains_key(&id) {
            return Err(LdfError::Keys("validator already registered"));
        }
        check_ownership(&key, ownership_proof)?;
        self.records.insert(
            id,
            KeyRecord {
                current: key,
                pending: None,
                suspended: false,
            },
        );
        Ok(())
    }

    /// Record an ordinary handover. It must enter the ledger at least
    /// `KeyChangeDelayEpochs` before the era ends, and takes effect at the
    /// era end.
    ///
    /// # Errors
    ///
    /// [`LdfError::Keys`] when late, when another handover is pending or
    /// when the new era does not start at the old era's end; the BPQS-2
    /// errors of the authorisation or the ownership proof.
    #[allow(clippy::too_many_arguments)]
    pub fn ordinary_handover(
        &mut self,
        id: &[u8; 32],
        next: ConsensusKey,
        authorisation: &[u8],
        next_ownership: &[u8],
        current_epoch: u64,
        epoch_len: u64,
        params: &LaneParams,
    ) -> Result<u64, LdfError> {
        let rec = self
            .records
            .get(id)
            .ok_or(LdfError::Keys("unknown validator"))?;
        if rec.pending.is_some() {
            return Err(LdfError::Keys("a handover is already pending"));
        }
        let era_end = rec.current.era_end(epoch_len)?;
        if next.era_start != era_end || next.era <= rec.current.era {
            return Err(LdfError::Keys(
                "the next era starts where the current era ends",
            ));
        }
        let effective_epoch = era_end / epoch_len.max(1);
        let delay = params.get(LaneParam::KeyChangeDelayEpochs);
        if current_epoch.saturating_add(delay) > effective_epoch {
            return Err(LdfError::Keys(
                "an ordinary handover must land KeyChangeDelayEpochs before the era end",
            ));
        }
        let (old_profile, old_pk) = decode(&rec.current)?;
        let (next_profile, next_pk) = decode(&next)?;
        let sig = Signature::from_bytes(old_profile, authorisation).map_err(LdfError::Bpqs)?;
        budlum_bpqs::verify_handover(
            old_profile,
            rec.current.era,
            &old_pk,
            next_profile,
            next.era,
            &next_pk,
            effective_epoch,
            &sig,
        )
        .map_err(LdfError::Bpqs)?;
        check_ownership(&next, next_ownership)?;
        if let Some(r) = self.records.get_mut(id) {
            r.pending = Some(PendingHandover {
                next,
                kind: HandoverKind::Ordinary,
                recorded_epoch: current_epoch,
                effective_epoch,
            });
        }
        Ok(effective_epoch)
    }

    /// The account's root key vetoes a pending ordinary handover during its
    /// delay.
    ///
    /// # Errors
    ///
    /// [`LdfError::Keys`] without a root verdict, without a pending ordinary
    /// handover, or after it took effect.
    pub fn veto(
        &mut self,
        id: &[u8; 32],
        root_verified: bool,
        current_epoch: u64,
    ) -> Result<(), LdfError> {
        if !root_verified {
            return Err(LdfError::Keys("a veto needs the account's root key"));
        }
        let rec = self
            .records
            .get_mut(id)
            .ok_or(LdfError::Keys("unknown validator"))?;
        match rec.pending {
            Some(p) if p.kind == HandoverKind::Ordinary && current_epoch < p.effective_epoch => {
                rec.pending = None;
                Ok(())
            }
            _ => Err(LdfError::Keys("no ordinary handover in its delay")),
        }
    }

    /// Record an emergency handover authorised by the account's root key.
    /// It replaces any pending ordinary handover.
    ///
    /// # Errors
    ///
    /// [`LdfError::Keys`] without a root verdict; the ownership-proof errors.
    pub fn emergency_handover(
        &mut self,
        id: &[u8; 32],
        next: ConsensusKey,
        next_ownership: &[u8],
        root_verified: bool,
        current_epoch: u64,
        params: &LaneParams,
    ) -> Result<u64, LdfError> {
        if !root_verified {
            return Err(LdfError::Keys(
                "an emergency handover needs the account's root key",
            ));
        }
        let rec = self
            .records
            .get(id)
            .ok_or(LdfError::Keys("unknown validator"))?;
        if next.era <= rec.current.era {
            return Err(LdfError::Keys("the next key needs a later era"));
        }
        check_ownership(&next, next_ownership)?;
        let effective_epoch =
            current_epoch.saturating_add(params.get(LaneParam::EmergencyKeyDelayEpochs));
        if let Some(r) = self.records.get_mut(id) {
            r.pending = Some(PendingHandover {
                next,
                kind: HandoverKind::Emergency,
                recorded_epoch: current_epoch,
                effective_epoch,
            });
        }
        Ok(effective_epoch)
    }

    /// Apply the handovers due at the start of `epoch` and suspend the
    /// seats whose era ended without one. Returns the suspended ids.
    pub fn enter_epoch(&mut self, epoch: u64, epoch_len: u64) -> Vec<[u8; 32]> {
        let height = epoch.saturating_mul(epoch_len);
        let mut suspended = Vec::new();
        for (id, rec) in &mut self.records {
            if let Some(p) = rec.pending {
                if p.effective_epoch <= epoch {
                    rec.current = p.next;
                    if p.kind == HandoverKind::Emergency {
                        // The emergency key's era starts at the effective
                        // height: the old era's leaves stop there.
                        rec.current.era_start = height;
                    }
                    rec.pending = None;
                    rec.suspended = false;
                    continue;
                }
            }
            let ended = rec
                .current
                .era_end(epoch_len)
                .map_or(true, |end| end <= height);
            if ended && !rec.suspended {
                rec.suspended = true;
                suspended.push(*id);
            }
        }
        suspended
    }

    /// The key that signs for `id` at `height`: none for a suspended seat or
    /// a height outside the current era.
    #[must_use]
    pub fn key_at(&self, id: &[u8; 32], height: u64, epoch_len: u64) -> Option<VoterKey> {
        let rec = self.records.get(id)?;
        if rec.suspended || height < rec.current.era_start {
            return None;
        }
        let end = rec.current.era_end(epoch_len).ok()?;
        if height >= end {
            return None;
        }
        rec.current.voter_key().ok()
    }
}
