//! What a person leaves to their heirs.
//!
//! The heirs are a circle. Every month the device writes a will: the keys of
//! every circle, sealed under a fresh key, as a file of the heirs' circle.
//! The fresh key goes to the Key Release Board in a time-locked grant, and
//! the grant of the month before is taken back. While the device is heard
//! from, no will ever opens; when it falls silent, the last one opens at the
//! end of the time the person chose. The board gets no will and the heirs
//! no key before then.

use crate::circle::{Circle, CircleError, EpochKeys};
use bud_core::board::{open_released, seal_board_capsule, BoardError, MAX_BOARD_CAPSULE_DAYS};
use bud_core::content_id::ContentKey;
use bud_core::grants::{
    build_grant, compute_grant_tag, Capsule, GrantBudError, GrantPolicy, GrantRow, GrantTerms,
};
use bud_core::hash::hash_fields_bytes;
use bud_core::hpke::HpkeKeyPair;
use bud_core::sealed_volume::Hash;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const WILL_TAG: &[u8] = b"BDLM_CIRCLE_WILL_V1";
/// The media type a will has in the heirs' circle.
pub const WILL_KIND: &str = "application/vnd.budlum.will";
/// The days between two wills.
pub const EVERY_DAYS: u64 = 30;
/// The days the heirs have once a will has opened.
const OPEN_DAYS: u64 = 28;
/// The longest silence a person can choose, in days: a board capsule lives
/// ninety days and the heirs need the last of them.
pub const LONGEST_SILENCE: u64 = MAX_BOARD_CAPSULE_DAYS - OPEN_DAYS;

/// Why no will was written or opened.
///
/// Convenience: the refusal of `write`, which `crates/bud-home/src/acts.rs`
/// calls.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WillError {
    /// A silence shorter than two wills or longer than the board keeps one.
    #[error("the silence is of {EVERY_DAYS} to {LONGEST_SILENCE} days")]
    Silence,
    /// The grant.
    #[error("the grant: {0:?}")]
    Grant(GrantBudError),
    /// The board.
    #[error(transparent)]
    Board(#[from] BoardError),
    /// The will does not open, or is another one.
    #[error("the will does not open")]
    Shut,
    /// A circle.
    #[error(transparent)]
    Circle(#[from] CircleError),
}

/// A will as a file of the heirs' circle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Will {
    /// The grant the board opens.
    pub tag: Hash,
    /// The epoch it opens at.
    pub opens_at_epoch: u32,
    /// The capsule: the board keeps only its commitment.
    capsule: String,
    /// The sealed keys.
    sealed: String,
}

/// What the wallet signs to put a will in force.
#[derive(Debug, Clone)]
pub struct Grant {
    /// The nonce behind the grant's tag.
    pub nonce: Hash,
    /// Its row.
    pub row: GrantRow,
    /// Its capsule.
    pub capsule: Vec<u8>,
    /// The secret that takes it back.
    pub revoke: Zeroizing<Hash>,
}

/// The clock of a chain: its epoch and how many make a day.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    /// The epoch now.
    pub epoch: u64,
    /// Epochs in a day.
    pub per_day: u64,
}

fn name_of(sealed: &[u8]) -> Hash {
    hash_fields_bytes(&[WILL_TAG, sealed])
}

/// Writes a will over `circles`. `nft` is any object the account owns: the
/// chain takes a grant only from an owner. `members` are the seven the board
/// names for the grant's tag (`bud_storageGetBoard`), so the caller draws
/// `nonce` first.
///
/// # Errors
///
/// [`WillError`].
pub fn write(
    circles: &[EpochKeys],
    (nft, nonce): (&Hash, &Hash),
    members: &[(Hash, Vec<u8>)],
    silence_days: u64,
    clock: Clock,
) -> Result<(Will, Grant), WillError> {
    if !(EVERY_DAYS..=LONGEST_SILENCE).contains(&silence_days) {
        return Err(WillError::Silence);
    }
    let days = |n: u64| clock.epoch.saturating_add(n.saturating_mul(clock.per_day));
    let opens_at_epoch = u32::try_from(days(silence_days)).map_err(|_| WillError::Silence)?;
    let tag = compute_grant_tag(nft, nonce);
    let key = ContentKey(rand::random());
    let plain = serde_json::to_vec(circles)
        .map(Zeroizing::new)
        .map_err(|e| CircleError::State(e.to_string()))?;
    let sealed = crate::keep::lock(&key.0, WILL_TAG, &plain).ok_or(WillError::Shut)?;
    let capsule = seal_board_capsule(members, &tag, (&name_of(&sealed), &key), None, &mut |out| {
        rand::fill(out);
    })?;
    let revoke: Zeroizing<Hash> = Zeroizing::new(rand::random());
    let terms = GrantTerms {
        revoke_secret: &revoke,
        capsule: &capsule,
        policy: GrantPolicy::BOARD.with(GrantPolicy::TIMELOCK),
        expires_at_epoch: days(silence_days.saturating_add(OPEN_DAYS)),
        opens_at_epoch,
    };
    let (row, bytes) = build_grant(nft, nonce, &terms, clock.epoch).map_err(WillError::Grant)?;
    let will = Will {
        tag,
        opens_at_epoch,
        capsule: hex::encode(&bytes),
        sealed: hex::encode(sealed),
    };
    let grant = Grant {
        nonce: *nonce,
        row,
        capsule: bytes,
        revoke,
    };
    Ok((will, grant))
}

impl Will {
    /// The capsule, as the board wants to see it.
    #[must_use]
    pub fn capsule(&self) -> &str {
        &self.capsule
    }

    /// Opens the will with what the members released to `ephemeral`: the
    /// keys of every circle, circle by circle, for [`Circle::recovered`].
    ///
    /// # Errors
    ///
    /// [`WillError::Board`] for fewer than five good shares.
    pub fn open(
        &self,
        ephemeral: &HpkeKeyPair,
        released: &[(Hash, Vec<u8>)],
    ) -> Result<BTreeMap<Hash, Vec<EpochKeys>>, WillError> {
        let bytes = |text: &str| hex::decode(text).map_err(|_| WillError::Shut);
        let capsule = Capsule::from_bytes(&bytes(&self.capsule)?).map_err(WillError::Grant)?;
        let (name, key) = open_released(&capsule, ephemeral, &self.tag, released, None)?;
        let sealed = bytes(&self.sealed)?;
        if name != name_of(&sealed) {
            return Err(WillError::Shut);
        }
        let plain = crate::keep::unlock(&key.0, WILL_TAG, &sealed).ok_or(WillError::Shut)?;
        let all: Vec<EpochKeys> = serde_json::from_slice(&plain).map_err(|_| WillError::Shut)?;
        let mut out: BTreeMap<Hash, Vec<EpochKeys>> = BTreeMap::new();
        for keys in all {
            out.entry(keys.circle).or_default().push(keys);
        }
        Ok(out)
    }
}

/// The wills that lie in the heirs' circle, the newest first.
#[must_use]
pub fn wills(heirs: &Circle) -> Vec<bud_core::circle_book::Id> {
    let files = heirs.files();
    let mut all: Vec<_> = files
        .standing()
        .filter(|row| row.version.kind == WILL_KIND)
        .map(|row| (row.version.said, row.version.version))
        .collect();
    all.sort_unstable_by(|a, b| b.cmp(a));
    all.into_iter().map(|(_, id)| id).collect()
}
