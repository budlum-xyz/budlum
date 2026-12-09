//! Slashing evidence of locked dual finality (8.7) and its delayed
//! execution.
//!
//! A double-signature slash is not executed when the evidence enters the
//! ledger but `SlashExecutionDelayEpochs` later, and while a hash-signature
//! alarm is active it is recorded and not executed. Evidence never expires:
//! the proof of conflicting finality must stay slashable when found late.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (`docs/pq/LDF_DESIGN.md` section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The kinds of evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OffenceKind {
    /// Two proposal signatures under one proposal leaf.
    DoubleProposal,
    /// Two prevote or precommit openings under one vote leaf.
    DoubleVote,
    /// Two locks for one `(height, round)` over different sealed digests.
    DoubleLock,
    /// Two attestations for one checkpoint height to different hashes.
    DoubleAttestation,
    /// Two LMS signatures under one key and counter.
    LmsCounterReuse,
    /// Attesters could not present an opening in the bitmap when challenged.
    UnbackedAttestation,
    /// A capability attestation shown wrong by deterministic re-execution.
    WrongKindAttestation,
}

impl OffenceKind {
    /// Whether this offence is a double signature under a hash-based key,
    /// suspended while a hash-signature alarm is active.
    #[must_use]
    pub const fn is_hash_double_signature(self) -> bool {
        matches!(
            self,
            Self::DoubleProposal
                | Self::DoubleVote
                | Self::DoubleLock
                | Self::DoubleAttestation
                | Self::LmsCounterReuse
        )
    }
}

impl OffenceKind {
    const ALL: [Self; 7] = [
        Self::DoubleProposal,
        Self::DoubleVote,
        Self::DoubleLock,
        Self::DoubleAttestation,
        Self::LmsCounterReuse,
        Self::UnbackedAttestation,
        Self::WrongKindAttestation,
    ];
}

impl crate::core::map_keys::MapKey for ([u8; 32], OffenceKind, u64) {
    fn to_key_string(&self) -> String {
        format!("{}:{:?}:{}", hex::encode(self.0), self.1, self.2)
    }
    fn from_key_string(s: &str) -> Result<Self, String> {
        use crate::core::map_keys::{parse_hex32, parse_uint, parts};
        let [offender, kind, height] = parts::<3>(s)?;
        let kind = OffenceKind::ALL
            .into_iter()
            .find(|k| format!("{k:?}") == kind)
            .ok_or_else(|| format!("unknown offence in map key `{s}`"))?;
        Ok((parse_hex32(offender)?, kind, parse_uint(height, "height")?))
    }
}

/// A recorded slash waiting for execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSlash {
    /// The offender's validator id.
    pub offender: [u8; 32],
    /// The offence.
    pub kind: OffenceKind,
    /// The epoch the evidence entered the ledger.
    pub recorded_epoch: u64,
    /// The first epoch it may execute in.
    pub execute_at: u64,
}

/// The queue of recorded slashes. Ordered: consensus data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashQueue {
    #[serde(with = "crate::core::map_keys")]
    pending: BTreeMap<([u8; 32], OffenceKind, u64), PendingSlash>,
}

impl SlashQueue {
    /// Record evidence. A second report of the same offence at the same
    /// height key is ignored.
    pub fn record(
        &mut self,
        offender: [u8; 32],
        kind: OffenceKind,
        slot_key: u64,
        epoch: u64,
        delay_epochs: u64,
    ) -> bool {
        let key = (offender, kind, slot_key);
        if self.pending.contains_key(&key) {
            return false;
        }
        self.pending.insert(
            key,
            PendingSlash {
                offender,
                kind,
                recorded_epoch: epoch,
                execute_at: epoch.saturating_add(delay_epochs),
            },
        );
        true
    }

    /// Take the slashes due at `epoch`. Hash double signatures stay queued
    /// while `hash_alarm` is set.
    pub fn take_due(&mut self, epoch: u64, hash_alarm: bool) -> Vec<PendingSlash> {
        let due: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| {
                p.execute_at <= epoch && !(hash_alarm && p.kind.is_hash_double_signature())
            })
            .map(|(k, _)| *k)
            .collect();
        due.into_iter()
            .filter_map(|k| self.pending.remove(&k))
            .collect()
    }

    /// Slashes still waiting.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}
