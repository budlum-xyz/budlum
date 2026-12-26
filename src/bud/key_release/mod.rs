//! The Key Release Board: releases a capsule's key on a chain condition
//! while its owner is away.
//!
//! Direct sharing (to a person, a link, a group) never reaches the board.
//! The board serves the modes where the owner is offline and the release
//! depends on the chain: a one-time view (`ONCE`), an offline sale, a time
//! lock.
//!
//! * **Members** are staked validators of both local lanes; each seats an
//!   X-Wing receive key with `RegisterBoardKey`, and the executor reads the
//!   member's lane from the validator sets, never from the transaction.
//! * **Selection** is by rule: for each capsule, `BOARD_MEMBERS` members
//!   ranked by the grant tag and the epoch seed, with each lane holding
//!   between `BOARD_MEMBERS - BOARD_THRESHOLD + 1` and
//!   `BOARD_THRESHOLD - 1` seats. Every lane alone stays below the
//!   threshold, so the mask comes out only when both lanes take part.
//! * **The shared secret** is a 32-byte mask, not the content key: the mask
//!   is split with Shamir ([`shamir`]), each share sealed to one member, and
//!   the key package wrapped under `KDF(mask, grant_tag)`. A one-time view
//!   puts the secret of its link in as well: the tag and the capsule stand in
//!   the chain, so a stranger may ask before the reader does, and then holds
//!   shares that open nothing.
//! * **Release:** the requester sends `ConsumeGrant` with an ephemeral
//!   receive key. Once the block that holds it is final under LDF, each
//!   member opens its share and seals it again to the ephemeral key
//!   (`release_share`); `BOARD_THRESHOLD` shares rebuild the mask and the
//!   key (`open_released`). `ONCE` rows are marked consumed, so a second
//!   request is refused. The requester's fee is split among the members
//!   that answer (`ReportRelease`); there is no pool.
//! * **What the board never sees:** the content, and who asked (only the
//!   ephemeral key).
//!
//! The open risk is stated: a threshold of members from both lanes acting
//! together can rebuild the mask before the condition holds, and no proof
//! catches it. Two lanes, stake, a capsule lifetime bound
//! ([`MAX_BOARD_CAPSULE_DAYS`]) and the owner's choice (nothing goes to the
//! board by itself) are the mitigations.
//!
//! `src/bud/registry.rs` seats keys, checks board capsules at issue and
//! records consumption and reports; `bud_storageGetBoard` answers the
//! selection a wallet seals to.

#[cfg(test)]
pub use bud_core::board::{open_released, seal_board_capsule};
pub use bud_core::board::{
    reseal_share, BoardError, BOARD_MEMBERS, BOARD_THRESHOLD, MAX_BOARD_CAPSULE_DAYS,
};

use super::grants::{Capsule, GrantPolicy};
use super::registry::{Address, BudRegistry};
use crate::consensus::ldf::sig::Lane;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::hpke::HpkeKeyPair;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Domain of a member's rank for one capsule.
const BOARD_RANK_TAG: &[u8] = b"bud/board-rank/v1";
/// Domain of a grant's fee escrow account.
const BOARD_ESCROW_TAG: &[u8] = b"bud/board-escrow/v1";

/// A seated board key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardKey {
    /// The member's lane, read from the validator sets.
    pub lane: Lane,
    /// The member's X-Wing receive key.
    pub kem_public: Vec<u8>,
}

/// A consumed board grant: who may still answer and what they are owed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consumption {
    /// The account that paid the release fee: it takes back what no member
    /// earned once the grant has ended.
    pub payer: Address,
    /// The requester's ephemeral receive key.
    pub ephemeral_public: Vec<u8>,
    /// The height of the block that holds the request: members release only
    /// once a final checkpoint covers it.
    pub height: u64,
    /// The fee the requester escrowed on the row, split among the first
    /// [`BOARD_THRESHOLD`] members that report.
    pub fee_atoms: u64,
    /// The members that reported their release.
    pub reported: Vec<Address>,
    /// What the reports have been paid so far.
    pub paid: u64,
}

/// The account that holds a release fee between `ConsumeGrant` and the
/// members' reports: one per grant, so no fee mixes with another and no
/// pool exists.
#[must_use]
pub fn escrow_account(grant_tag: &[u8; 32]) -> Address {
    hash_fields_bytes(&[BOARD_ESCROW_TAG, grant_tag])
}

impl Consumption {
    /// The payout of the next report: an equal part of the fee for each of
    /// the first [`BOARD_THRESHOLD`] reporters, the remainder to the last of
    /// them, nothing after.
    #[must_use]
    pub fn next_payout(&self) -> u64 {
        let paid_seats = u64::from(BOARD_THRESHOLD);
        let seat = u64::try_from(self.reported.len()).unwrap_or(u64::MAX);
        if seat >= paid_seats {
            return 0;
        }
        let part = self.fee_atoms / paid_seats;
        if seat + 1 == paid_seats {
            self.fee_atoms - part * (paid_seats - 1)
        } else {
            part
        }
    }
}

/// Why a board step was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyReleaseError {
    /// The lanes do not seat enough members for a capsule.
    #[error("the board seats {a} lane A and {b} lane B members; a capsule needs each lane to hold {min} to {max} of {BOARD_MEMBERS}")]
    TooFewMembers {
        /// Lane A members seated.
        a: usize,
        /// Lane B members seated.
        b: usize,
        /// Fewest seats a lane takes.
        min: usize,
        /// Most seats a lane takes.
        max: usize,
    },
    /// The capsule or a key in it.
    #[error(transparent)]
    Capsule(#[from] BoardError),
    /// The capsule names other members or another threshold than the rule.
    #[error("the capsule's members are not the board's selection")]
    WrongMembers,
    /// The request is not final yet.
    #[error("the request at height {height} is not final (final height {final_height})")]
    NotFinal {
        /// The request's height.
        height: u64,
        /// The highest final height.
        final_height: u64,
    },
}

/// Seats a lane takes in one capsule: enough that the other lane alone
/// stays below the threshold, few enough that this lane alone does too.
#[must_use]
fn lane_seats() -> (usize, usize) {
    let t = usize::from(BOARD_THRESHOLD);
    (BOARD_MEMBERS + 1 - t, t - 1)
}

fn rank(seed: &[u8; 32], grant_tag: &[u8; 32], member: &Address) -> [u8; 32] {
    hash_fields_bytes(&[BOARD_RANK_TAG, seed, grant_tag, member])
}

/// The members of the capsule for `grant_tag` under `seed`, in ascending
/// address order (the capsule's order). Each lane is ranked by
/// `H(tag, seed, grant tag, member)`; each takes its minimum of seats, then
/// the best remaining ranks fill the rest without a lane passing its
/// maximum.
///
/// # Errors
///
/// [`KeyReleaseError::TooFewMembers`] when the lanes cannot fill a capsule.
pub fn select_members(
    keys: &BTreeMap<Address, BoardKey>,
    grant_tag: &[u8; 32],
    seed: &[u8; 32],
) -> Result<Vec<Address>, KeyReleaseError> {
    let (min, max) = lane_seats();
    let ranked = |lane: Lane| {
        let mut members: Vec<([u8; 32], Address)> = keys
            .iter()
            .filter(|(_, k)| k.lane == lane)
            .map(|(m, _)| (rank(seed, grant_tag, m), *m))
            .collect();
        members.sort_unstable();
        members
    };
    let a = ranked(Lane::A);
    let b = ranked(Lane::B);
    if a.len() < min || b.len() < min || a.len() + b.len() < BOARD_MEMBERS {
        return Err(KeyReleaseError::TooFewMembers {
            a: a.len(),
            b: b.len(),
            min,
            max,
        });
    }
    let (mut ia, mut ib) = (min, min);
    while ia + ib < BOARD_MEMBERS {
        let take_a = match (a.get(ia), b.get(ib)) {
            (Some(x), Some(y)) => ib >= max || (ia < max && x.0 <= y.0),
            (Some(_), None) => true,
            (None, _) => false,
        };
        if take_a {
            ia += 1;
        } else {
            ib += 1;
        }
    }
    let mut members: Vec<Address> = a
        .iter()
        .take(ia)
        .chain(b.iter().take(ib))
        .map(|(_, m)| *m)
        .collect();
    members.sort_unstable();
    Ok(members)
}

/// Check a board capsule against the board's selection for its row:
/// exactly the selected members, the rule's threshold.
///
/// # Errors
///
/// [`KeyReleaseError::WrongMembers`].
pub fn check_board_capsule(capsule: &Capsule, selected: &[Address]) -> Result<(), KeyReleaseError> {
    match capsule {
        Capsule::Board {
            threshold, shares, ..
        } if *threshold == BOARD_THRESHOLD
            && shares.len() == selected.len()
            && shares.iter().zip(selected).all(|(s, m)| s.member == *m) =>
        {
            Ok(())
        }
        _ => Err(KeyReleaseError::WrongMembers),
    }
}

/// A member's release: open its share with its receive key and seal it
/// again to the requester's ephemeral key, once the request is final.
///
/// # Errors
///
/// [`KeyReleaseError::NotFinal`] before a final checkpoint covers the
/// request, and what [`reseal_share`] refuses.
///
/// Convenience: the tests of `src/bud/registry.rs` release a share with it; a
/// node answers through `may_release` in `src/network/relayed_io.rs`.
pub fn release_share(
    capsule: &Capsule,
    member: (&Address, &HpkeKeyPair),
    grant_tag: &[u8; 32],
    consumption: &Consumption,
    final_height: u64,
) -> Result<Vec<u8>, KeyReleaseError> {
    let consumed_final = final_height >= consumption.height;
    if crate::consensus::universal_finality::GatedAction::OneTimeGrantConsume
        .admits(&crate::consensus::universal_finality::GateContext::ldf_only(consumed_final))
        .is_err()
    {
        return Err(KeyReleaseError::NotFinal {
            height: consumption.height,
            final_height,
        });
    }
    Ok(reseal_share(
        capsule,
        member,
        grant_tag,
        &consumption.ephemeral_public,
    )?)
}

/// What a member needs to know of the chain before it releases a share of
/// `grant_tag`: the row the capsule has to fit, and the key to seal to. A
/// request that was paid for names its own key. A time-locked grant whose
/// hour has come opens to whoever asks: what it leads to is sealed to the
/// heirs besides, so that nobody can take the key before them.
///
/// # Errors
///
/// Why the member keeps its share, in words for the one who asks.
pub fn may_release(
    registry: &BudRegistry,
    grant_tag: &[u8; 32],
    ephemeral: Option<&[u8]>,
    (epoch, final_height): (u64, u64),
) -> Result<(super::grants::GrantRow, Vec<u8>), String> {
    let row = registry
        .active_grant(grant_tag, epoch)
        .filter(|row| row.policy.contains(GrantPolicy::BOARD))
        .ok_or("the board holds no such grant")?;
    if let Some(consumption) = registry.consumption(grant_tag) {
        if final_height >= consumption.height {
            return Ok((*row, consumption.ephemeral_public.clone()));
        }
        return Err("the request is not final yet".into());
    }
    if !row.policy.contains(GrantPolicy::TIMELOCK) || row.policy.contains(GrantPolicy::ONCE) {
        return Err("nobody has asked for this grant on the chain".into());
    }
    if row.opens_at_epoch == 0 || epoch < u64::from(row.opens_at_epoch) {
        return Err(format!("this grant opens at epoch {}", row.opens_at_epoch));
    }
    ephemeral
        .map(|key| (*row, key.to_vec()))
        .ok_or_else(|| "missing `ephemeral`".into())
}

#[cfg(test)]
mod tests {
    use super::super::content_id::ContentKey;
    use super::*;

    fn stream(seed: u8) -> impl FnMut(&mut [u8]) {
        let mut n = seed;
        move |buf: &mut [u8]| {
            for b in buf {
                n = n.wrapping_mul(29).wrapping_add(11);
                *b = n;
            }
        }
    }

    /// Four lane A and four lane B members, keys from fixed seeds.
    fn board() -> (BTreeMap<Address, BoardKey>, BTreeMap<Address, HpkeKeyPair>) {
        let mut keys = BTreeMap::new();
        let mut pairs = BTreeMap::new();
        for i in 1..=8u8 {
            let pair = HpkeKeyPair::from_seed(&[i; 32]).unwrap();
            let lane = if i <= 4 { Lane::A } else { Lane::B };
            keys.insert(
                [i; 32],
                BoardKey {
                    lane,
                    kem_public: pair.public_key().to_vec(),
                },
            );
            pairs.insert([i; 32], pair);
        }
        (keys, pairs)
    }

    #[test]
    fn selection_keeps_every_lane_below_the_threshold() {
        let (keys, _) = board();
        let (min, max) = lane_seats();
        assert_eq!((min, max), (3, 4));
        for t in 0..32u8 {
            let members = select_members(&keys, &[t; 32], &[9; 32]).unwrap();
            assert_eq!(members.len(), BOARD_MEMBERS);
            assert!(members.windows(2).all(|w| w[0] < w[1]));
            let a = members.iter().filter(|m| keys[*m].lane == Lane::A).count();
            assert!((min..=max).contains(&a), "lane A holds {a}");
            assert!((min..=max).contains(&(BOARD_MEMBERS - a)));
        }
        assert_eq!(
            select_members(&keys, &[1; 32], &[9; 32]),
            select_members(&keys, &[1; 32], &[9; 32]),
            "the rule is deterministic"
        );
        let mut thin = keys.clone();
        thin.retain(|m, _| m[0] != 5 && m[0] != 6);
        assert!(matches!(
            select_members(&thin, &[1; 32], &[9; 32]),
            Err(KeyReleaseError::TooFewMembers { .. })
        ));
    }

    #[test]
    fn a_final_request_releases_the_key_and_one_lane_alone_does_not() {
        let (keys, pairs) = board();
        let grant_tag = [0x33u8; 32];
        let members = select_members(&keys, &grant_tag, &[9; 32]).unwrap();
        let with_keys: Vec<(Address, Vec<u8>)> = members
            .iter()
            .map(|m| (*m, keys[m].kem_public.clone()))
            .collect();
        let object = [0x44u8; 32];
        let key = ContentKey([0x55u8; 32]);
        let capsule = seal_board_capsule(
            &with_keys,
            &grant_tag,
            (&object, &key),
            None,
            &mut stream(3),
        )
        .unwrap();
        check_board_capsule(&capsule, &members).unwrap();
        assert!(Capsule::from_bytes(&capsule.to_bytes()).is_ok());

        let ephemeral = HpkeKeyPair::from_seed(&[0x77; 32]).unwrap();
        let consumption = Consumption {
            payer: [0xEE; 32],
            ephemeral_public: ephemeral.public_key().to_vec(),
            height: 100,
            fee_atoms: 0,
            reported: Vec::new(),
            paid: 0,
        };
        // Not before the request is final.
        assert!(matches!(
            release_share(
                &capsule,
                (&members[0], &pairs[&members[0]]),
                &grant_tag,
                &consumption,
                99
            ),
            Err(KeyReleaseError::NotFinal { .. })
        ));
        let released: Vec<(Address, Vec<u8>)> = members
            .iter()
            .map(|m| {
                (
                    *m,
                    release_share(&capsule, (m, &pairs[m]), &grant_tag, &consumption, 100).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            open_released(&capsule, &ephemeral, &grant_tag, &released[..5], None).unwrap(),
            (object, key.clone())
        );
        // Every member of one lane together: below the threshold.
        for lane in [Lane::A, Lane::B] {
            let one_lane: Vec<(Address, Vec<u8>)> = released
                .iter()
                .filter(|(m, _)| keys[m].lane == lane)
                .cloned()
                .collect();
            assert!(one_lane.len() < usize::from(BOARD_THRESHOLD));
            assert!(open_released(&capsule, &ephemeral, &grant_tag, &one_lane, None).is_err());
        }
        // Another requester's key opens nothing.
        let other = HpkeKeyPair::from_seed(&[0x78; 32]).unwrap();
        assert!(open_released(&capsule, &other, &grant_tag, &released, None).is_err());
        // A capsule for other members is refused at the door.
        assert_eq!(
            check_board_capsule(&capsule, &members[1..]),
            Err(KeyReleaseError::WrongMembers)
        );
    }

    #[test]
    fn the_fee_goes_to_the_first_threshold_reporters() {
        let mut c = Consumption {
            payer: [0xEE; 32],
            ephemeral_public: Vec::new(),
            height: 0,
            fee_atoms: 1003,
            reported: Vec::new(),
            paid: 0,
        };
        let mut paid = 0;
        for i in 0..BOARD_MEMBERS {
            let p = c.next_payout();
            if i >= usize::from(BOARD_THRESHOLD) {
                assert_eq!(p, 0);
            }
            paid += p;
            c.reported.push([i as u8; 32]);
        }
        assert_eq!(paid, 1003);
    }
}
