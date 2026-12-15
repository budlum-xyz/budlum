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
//! * **Selection** is by rule: for each capsule, [`BOARD_MEMBERS`] members
//!   ranked by the grant tag and the epoch seed, with each lane holding
//!   between `BOARD_MEMBERS - BOARD_THRESHOLD + 1` and
//!   `BOARD_THRESHOLD - 1` seats. Every lane alone stays below the
//!   threshold, so the mask comes out only when both lanes take part.
//! * **The shared secret** is a 32-byte mask, not the content key: the mask
//!   is split with Shamir ([`shamir`]), each share sealed to one member, and
//!   the key package wrapped under `KDF(mask, grant_tag)`.
//! * **Release:** the requester sends `ConsumeGrant` with an ephemeral
//!   receive key. Once the block that holds it is final under LDF, each
//!   member opens its share and seals it again to the ephemeral key
//!   ([`release_share`]); `BOARD_THRESHOLD` shares rebuild the mask and the
//!   key ([`open_released`]). `ONCE` rows are marked consumed, so a second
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
//! WIRING: `BudRegistry` seats keys, checks board capsules at issue and
//! records consumption and reports; `bud_storageGetBoard` answers the
//! selection a wallet seals to.

pub mod shamir;

#[cfg(test)]
use super::content_id::ContentKey;
use super::grants::Capsule;
#[cfg(test)]
use super::grants::{BoardShare, BOARD_WRAPPED_KEY_BYTES};
#[cfg(test)]
use super::keys::KEYPKG_PLAINTEXT_LEN;
use super::registry::Address;
#[cfg(test)]
use super::registry::ObjectKey;
use crate::consensus::ldf::sig::Lane;
use crate::core::hash::hash_fields_bytes;
#[cfg(test)]
use crate::crypto::hpke::HpkeKeyPair;
#[cfg(test)]
use crate::crypto::hpke::{HpkeEnvelope, HPKE_PUBLIC_KEY_LEN};
#[cfg(test)]
use chacha20poly1305::aead::Aead;
#[cfg(test)]
use chacha20poly1305::aead::KeyInit;
#[cfg(test)]
use chacha20poly1305::aead::Payload;
#[cfg(test)]
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(test)]
use zeroize::Zeroize;

test_visible! {
    /// Members one capsule names.
    const BOARD_MEMBERS: usize = 7;
}

/// Members whose shares rebuild the mask.
pub const BOARD_THRESHOLD: u8 = 5;

/// The longest a board capsule may live, in days (testnet).
pub const MAX_BOARD_CAPSULE_DAYS: u64 = 90;

/// Domain of a member's rank for one capsule.
const BOARD_RANK_TAG: &[u8] = b"bud/board-rank/v1";
/// Domain of the key that wraps a capsule's key package under its mask.
#[cfg(test)]
const BOARD_WRAP_TAG: &[u8] = b"bud/board-wrap/v1";
/// HPKE `info` of a share sealed to a member.
#[cfg(test)]
const BOARD_SHARE_INFO: &[u8] = b"bud/board-share/v1";
/// HPKE `info` of a share released to a requester.
#[cfg(test)]
const BOARD_RELEASE_INFO: &[u8] = b"bud/board-release/v1";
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
    /// A receive key is not an X-Wing key.
    #[error("not an X-Wing receive key")]
    BadKey,
    /// Sealing, opening or rebuilding failed.
    #[error("the capsule does not open")]
    Open,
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

impl From<shamir::ShamirError> for KeyReleaseError {
    fn from(_: shamir::ShamirError) -> Self {
        Self::Open
    }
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

#[cfg(test)]
fn wrap_key(mask: &[u8; 32], grant_tag: &[u8; 32]) -> ChaCha20Poly1305 {
    let mut key = hash_fields_bytes(&[BOARD_WRAP_TAG, mask, grant_tag]);
    let cipher = ChaCha20Poly1305::new(&key.into());
    key.zeroize();
    cipher
}

#[cfg(test)]
fn package(object: &ObjectKey, content_key: &ContentKey) -> [u8; KEYPKG_PLAINTEXT_LEN] {
    let mut pt = [0u8; KEYPKG_PLAINTEXT_LEN];
    pt.iter_mut()
        .zip(object.iter().chain(content_key.0.iter()))
        .for_each(|(o, b)| *o = *b);
    pt
}

/// WIRING: library - the board flow runs in clients, not in the node: the
/// seller seals here, a member answers with `release_share`, the buyer opens
/// with `open_released`.
///
/// Seal `(object, content_key)` for the board: a fresh mask split among
/// `members` (with their receive keys, ascending), each share sealed to its
/// member, and the key package wrapped under the mask. `fill` supplies the
/// mask and the polynomial's coefficients.
///
/// # Errors
///
/// [`KeyReleaseError::BadKey`] for a receive key that is not X-Wing,
/// [`KeyReleaseError::WrongMembers`] for a member list that is not
/// [`BOARD_MEMBERS`] ascending addresses.
#[cfg(test)]
pub fn seal_board_capsule(
    members: &[(Address, Vec<u8>)],
    grant_tag: &[u8; 32],
    (object, content_key): (&ObjectKey, &ContentKey),
    fill: &mut dyn FnMut(&mut [u8]),
) -> Result<Capsule, KeyReleaseError> {
    if members.len() != BOARD_MEMBERS || members.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(KeyReleaseError::WrongMembers);
    }
    let mut mask = [0u8; 32];
    fill(&mut mask);
    let xs: Vec<u8> = (1u8..).take(BOARD_MEMBERS).collect();
    let shares = shamir::split(&mask, BOARD_THRESHOLD, &xs, fill)?;
    let mut sealed = Vec::with_capacity(BOARD_MEMBERS);
    for ((member, kem), share) in members.iter().zip(&shares) {
        if kem.len() != HPKE_PUBLIC_KEY_LEN {
            mask.zeroize();
            return Err(KeyReleaseError::BadKey);
        }
        let mut plain = [0u8; 33];
        plain[0] = share.x;
        plain[1..].copy_from_slice(&share.y);
        let envelope =
            HpkeEnvelope::seal(kem, BOARD_SHARE_INFO, &share_aad(grant_tag, member), &plain);
        plain.zeroize();
        let envelope = envelope.map_err(|_| KeyReleaseError::BadKey)?;
        sealed.push(BoardShare {
            member: *member,
            sealed: envelope.to_bytes(),
        });
    }
    let mut pt = package(object, content_key);
    let wrapped = wrap_key(&mask, grant_tag).encrypt(
        &Nonce::default(),
        Payload {
            msg: &pt,
            aad: grant_tag,
        },
    );
    pt.zeroize();
    mask.zeroize();
    let wrapped_key = wrapped.map_err(|_| KeyReleaseError::Open)?;
    debug_assert_eq!(wrapped_key.len(), BOARD_WRAPPED_KEY_BYTES);
    Ok(Capsule::Board {
        threshold: BOARD_THRESHOLD,
        shares: sealed,
        wrapped_key,
    })
}

#[cfg(test)]
fn share_aad(grant_tag: &[u8; 32], member: &Address) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(grant_tag);
    aad.extend_from_slice(member);
    aad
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
/// request; [`KeyReleaseError::Open`] when the capsule holds no share for
/// `member` or it does not open; [`KeyReleaseError::BadKey`] for an
/// ephemeral key that is not X-Wing.
#[cfg(test)]
pub fn release_share(
    capsule: &Capsule,
    (member, member_key): (&Address, &HpkeKeyPair),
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
    let Capsule::Board { shares, .. } = capsule else {
        return Err(KeyReleaseError::Open);
    };
    let share = shares
        .iter()
        .find(|s| s.member == *member)
        .ok_or(KeyReleaseError::Open)?;
    let envelope = HpkeEnvelope::from_bytes(&share.sealed).map_err(|_| KeyReleaseError::Open)?;
    let mut plain = member_key
        .open(BOARD_SHARE_INFO, &share_aad(grant_tag, member), &envelope)
        .map_err(|_| KeyReleaseError::Open)?;
    let released = HpkeEnvelope::seal(
        &consumption.ephemeral_public,
        BOARD_RELEASE_INFO,
        &share_aad(grant_tag, member),
        &plain,
    );
    plain.zeroize();
    Ok(released.map_err(|_| KeyReleaseError::BadKey)?.to_bytes())
}

/// The requester's side: open released shares with the ephemeral key,
/// rebuild the mask and unwrap `(object, content key)`.
///
/// # Errors
///
/// [`KeyReleaseError::Open`] for fewer than the threshold of good shares, a
/// share that does not open, or a wrapped key the mask does not open.
#[cfg(test)]
pub fn open_released(
    capsule: &Capsule,
    ephemeral: &HpkeKeyPair,
    grant_tag: &[u8; 32],
    released: &[(Address, Vec<u8>)],
) -> Result<(ObjectKey, ContentKey), KeyReleaseError> {
    let Capsule::Board {
        threshold,
        wrapped_key,
        ..
    } = capsule
    else {
        return Err(KeyReleaseError::Open);
    };
    let mut shares = Vec::with_capacity(released.len());
    for (member, bytes) in released {
        let envelope = HpkeEnvelope::from_bytes(bytes).map_err(|_| KeyReleaseError::Open)?;
        let mut plain = ephemeral
            .open(BOARD_RELEASE_INFO, &share_aad(grant_tag, member), &envelope)
            .map_err(|_| KeyReleaseError::Open)?;
        if plain.len() != 33 {
            plain.zeroize();
            return Err(KeyReleaseError::Open);
        }
        let mut y = [0u8; 32];
        y.copy_from_slice(&plain[1..]);
        shares.push(shamir::Share { x: plain[0], y });
        plain.zeroize();
    }
    if shares.len() < usize::from(*threshold) {
        return Err(KeyReleaseError::Open);
    }
    let mut mask = shamir::combine(&shares)?;
    let opened = wrap_key(&mask, grant_tag).decrypt(
        &Nonce::default(),
        Payload {
            msg: wrapped_key,
            aad: grant_tag,
        },
    );
    mask.zeroize();
    let mut pt = opened.map_err(|_| KeyReleaseError::Open)?;
    if pt.len() != KEYPKG_PLAINTEXT_LEN {
        pt.zeroize();
        return Err(KeyReleaseError::Open);
    }
    let mut object = [0u8; 32];
    object.copy_from_slice(&pt[..32]);
    let mut key = [0u8; 32];
    key.copy_from_slice(&pt[32..]);
    pt.zeroize();
    Ok((object, ContentKey(key)))
}

#[cfg(test)]
mod tests {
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
        let capsule =
            seal_board_capsule(&with_keys, &grant_tag, (&object, &key), &mut stream(3)).unwrap();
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
            open_released(&capsule, &ephemeral, &grant_tag, &released[..5]).unwrap(),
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
            assert!(open_released(&capsule, &ephemeral, &grant_tag, &one_lane).is_err());
        }
        // Another requester's key opens nothing.
        let other = HpkeKeyPair::from_seed(&[0x78; 32]).unwrap();
        assert!(open_released(&capsule, &other, &grant_tag, &released).is_err());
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
