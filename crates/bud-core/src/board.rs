//! What a client and a board member do with a board capsule: the owner seals
//! the key package to the members, a member opens its share and seals it
//! again to whoever asks with right, and that one opens what five of them
//! released. The node decides when a member may (`src/bud/key_release`).

use crate::content_id::ContentKey;
use crate::grants::{BoardShare, Capsule, BOARD_WRAPPED_KEY_BYTES};
use crate::hash::hash_fields_bytes;
use crate::hpke::{HpkeEnvelope, HpkeKeyPair, HPKE_PUBLIC_KEY_LEN};
use crate::ids::ObjectKey;
use crate::keys::KEYPKG_PLAINTEXT_LEN;
use crate::shamir;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use zeroize::Zeroize;

type Address = [u8; 32];

/// Members one capsule names.
pub const BOARD_MEMBERS: usize = 7;
/// Members whose shares rebuild the mask.
pub const BOARD_THRESHOLD: u8 = 5;
/// The longest a board capsule may live, in days (testnet).
pub const MAX_BOARD_CAPSULE_DAYS: u64 = 90;

/// Domain of the key that wraps a capsule's key package under its mask.
const BOARD_WRAP_TAG: &[u8] = b"bud/board-wrap/v1";
/// HPKE `info` of a share sealed to a member.
const BOARD_SHARE_INFO: &[u8] = b"bud/board-share/v1";
/// HPKE `info` of a share released to a requester.
const BOARD_RELEASE_INFO: &[u8] = b"bud/board-release/v1";

/// Why a board capsule was not sealed or did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BoardError {
    /// A receive key is not an X-Wing key.
    #[error("not an X-Wing receive key")]
    BadKey,
    /// Sealing, opening or rebuilding failed.
    #[error("the capsule does not open")]
    Open,
    /// Not seven members in ascending order.
    #[error("the capsule's members are not the board's selection")]
    WrongMembers,
}

impl From<shamir::ShamirError> for BoardError {
    fn from(_: shamir::ShamirError) -> Self {
        Self::Open
    }
}

fn wrap_key(mask: &[u8; 32], grant_tag: &[u8; 32], link: Option<&[u8; 32]>) -> ChaCha20Poly1305 {
    let mut key = match link {
        Some(link) => hash_fields_bytes(&[BOARD_WRAP_TAG, mask, grant_tag, link]),
        None => hash_fields_bytes(&[BOARD_WRAP_TAG, mask, grant_tag]),
    };
    let cipher = ChaCha20Poly1305::new(&key.into());
    key.zeroize();
    cipher
}

fn package(object: &ObjectKey, content_key: &ContentKey) -> [u8; KEYPKG_PLAINTEXT_LEN] {
    let mut pt = [0u8; KEYPKG_PLAINTEXT_LEN];
    pt.iter_mut()
        .zip(object.iter().chain(content_key.0.iter()))
        .for_each(|(o, b)| *o = *b);
    pt
}

/// Seal `(object, content_key)` for the board: a fresh mask split among
/// `members` (with their receive keys, ascending), each share sealed to its
/// member, and the key package wrapped under the mask. `fill` supplies the
/// mask and the polynomial's coefficients.
///
/// The capsule and its tag stand in the chain, and whoever asks the board
/// first is answered. So a one-time view is sealed with `link`, a secret that
/// travels to its reader outside the chain, behind the link's `#`: a stranger
/// who asks first may use the view up, but reads nothing. `None` is for a
/// sale, which only the buyer may claim, and for a will, whose sealed bytes
/// only the heirs hold.
///
/// # Errors
///
/// [`BoardError::BadKey`] for a receive key that is not X-Wing,
/// [`BoardError::WrongMembers`] for a member list that is not
/// [`BOARD_MEMBERS`] ascending addresses.
pub fn seal_board_capsule(
    members: &[(Address, Vec<u8>)],
    grant_tag: &[u8; 32],
    (object, content_key): (&ObjectKey, &ContentKey),
    link: Option<&[u8; 32]>,
    fill: &mut dyn FnMut(&mut [u8]),
) -> Result<Capsule, BoardError> {
    let ascending = members
        .iter()
        .zip(members.iter().skip(1))
        .all(|((a, _), (b, _))| a < b);
    if members.len() != BOARD_MEMBERS || !ascending {
        return Err(BoardError::WrongMembers);
    }
    let mut mask = [0u8; 32];
    fill(&mut mask);
    let xs: Vec<u8> = (1u8..).take(BOARD_MEMBERS).collect();
    let shares = shamir::split(&mask, BOARD_THRESHOLD, &xs, fill)?;
    let mut sealed = Vec::with_capacity(BOARD_MEMBERS);
    for ((member, kem), share) in members.iter().zip(&shares) {
        if kem.len() != HPKE_PUBLIC_KEY_LEN {
            mask.zeroize();
            return Err(BoardError::BadKey);
        }
        let mut plain = [0u8; 33];
        if let Some((x, y)) = plain.split_first_mut() {
            *x = share.x;
            y.copy_from_slice(&share.y);
        }
        let envelope =
            HpkeEnvelope::seal(kem, BOARD_SHARE_INFO, &share_aad(grant_tag, member), &plain);
        plain.zeroize();
        let envelope = envelope.map_err(|_| BoardError::BadKey)?;
        sealed.push(BoardShare {
            member: *member,
            sealed: envelope.to_bytes(),
        });
    }
    let mut pt = package(object, content_key);
    let wrapped = wrap_key(&mask, grant_tag, link).encrypt(
        &Nonce::default(),
        Payload {
            msg: &pt,
            aad: grant_tag,
        },
    );
    pt.zeroize();
    mask.zeroize();
    let wrapped_key = wrapped.map_err(|_| BoardError::Open)?;
    debug_assert_eq!(wrapped_key.len(), BOARD_WRAPPED_KEY_BYTES);
    Ok(Capsule::Board {
        threshold: BOARD_THRESHOLD,
        shares: sealed,
        wrapped_key,
    })
}

fn share_aad(grant_tag: &[u8; 32], member: &Address) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(grant_tag);
    aad.extend_from_slice(member);
    aad
}

/// A member's share of `capsule`, opened with its receive key and sealed
/// again to `ephemeral`. Whether the time has come is the caller's to know.
///
/// # Errors
///
/// [`BoardError::Open`] when the capsule holds no share for `member` or it
/// does not open; [`BoardError::BadKey`] for an ephemeral key that is not
/// X-Wing.
pub fn reseal_share(
    capsule: &Capsule,
    (member, member_key): (&Address, &HpkeKeyPair),
    grant_tag: &[u8; 32],
    ephemeral: &[u8],
) -> Result<Vec<u8>, BoardError> {
    let Capsule::Board { shares, .. } = capsule else {
        return Err(BoardError::Open);
    };
    let share = shares
        .iter()
        .find(|s| s.member == *member)
        .ok_or(BoardError::Open)?;
    let envelope = HpkeEnvelope::from_bytes(&share.sealed).map_err(|_| BoardError::Open)?;
    let mut plain = member_key
        .open(BOARD_SHARE_INFO, &share_aad(grant_tag, member), &envelope)
        .map_err(|_| BoardError::Open)?;
    let released = HpkeEnvelope::seal(
        ephemeral,
        BOARD_RELEASE_INFO,
        &share_aad(grant_tag, member),
        &plain,
    );
    plain.zeroize();
    Ok(released.map_err(|_| BoardError::BadKey)?.to_bytes())
}

/// The requester's side: open released shares with the ephemeral key,
/// rebuild the mask and unwrap `(object, content key)`; `link` is the secret
/// the capsule was sealed with, if any.
///
/// # Errors
///
/// [`BoardError::Open`] for fewer than the threshold of good shares, a
/// share that does not open, or a wrapped key the mask does not open.
pub fn open_released(
    capsule: &Capsule,
    ephemeral: &HpkeKeyPair,
    grant_tag: &[u8; 32],
    released: &[(Address, Vec<u8>)],
    link: Option<&[u8; 32]>,
) -> Result<(ObjectKey, ContentKey), BoardError> {
    let Capsule::Board {
        threshold,
        wrapped_key,
        ..
    } = capsule
    else {
        return Err(BoardError::Open);
    };
    let mut shares = Vec::with_capacity(released.len());
    for (member, bytes) in released {
        let envelope = HpkeEnvelope::from_bytes(bytes).map_err(|_| BoardError::Open)?;
        let mut plain = ephemeral
            .open(BOARD_RELEASE_INFO, &share_aad(grant_tag, member), &envelope)
            .map_err(|_| BoardError::Open)?;
        let share = plain.split_first().and_then(|(x, y)| {
            Some(shamir::Share {
                x: *x,
                y: y.try_into().ok()?,
            })
        });
        plain.zeroize();
        shares.push(share.ok_or(BoardError::Open)?);
    }
    if shares.len() < usize::from(*threshold) {
        return Err(BoardError::Open);
    }
    let mut mask = shamir::combine(&shares)?;
    let opened = wrap_key(&mask, grant_tag, link).decrypt(
        &Nonce::default(),
        Payload {
            msg: wrapped_key,
            aad: grant_tag,
        },
    );
    mask.zeroize();
    let mut pt = opened.map_err(|_| BoardError::Open)?;
    let package = pt
        .split_first_chunk::<32>()
        .and_then(|(object, key)| Some((*object, ContentKey(key.try_into().ok()?))));
    pt.zeroize();
    package.ok_or(BoardError::Open)
}
