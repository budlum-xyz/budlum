//! The one B.U.D. grant system: a 112-byte row on chain and a capsule beside it.
//! `src/bud/registry.rs` keeps the rows, `src/bud/client.rs` builds grants for
//! the CLI.
//!
//! A [`GrantRow`] is the only grant state the chain keeps. It never names the
//! content, the issuer or the grantee, and it is exactly [`GRANT_ROW_BYTES`]
//! long:
//!
//! | Field | Bytes | Meaning |
//! |---|---:|---|
//! | `grant_tag` | 32 | `H(BDLM_BUD_GRANT_V1 ‖ nft ‖ nonce)`, unlinkable to the grantee |
//! | `revoke_lock` | 32 | `H(BDLM_BUD_GRANT_REVOKE_V2 ‖ grant_tag ‖ secret)` |
//! | `capsule` | 32 | the capsule's B.U.D. object commitment |
//! | `expires_at_epoch` | 8 | the epoch the grant stops at |
//! | `policy` | 4 | [`GrantPolicy`] bits: `ONCE`, `BOARD`, `SALE`, `TIMELOCK` |
//! | `opens_at_epoch` | 4 | with `TIMELOCK` the epoch the board opens it at, else zero |
//!
//! Revoking reveals the lock's preimage: hash based and single use, where the
//! row used to hold a 1,952-byte one-time disabled signature profile public key. The capsule is
//! a small B.U.D. object: the content key sealed to one X-Wing key in the
//! direct modes (to a person, to whoever holds a link, to a group), or mask
//! shares sealed to key release board members in the board modes. It travels
//! in the issuing transaction and is checked against the row there; the state
//! keeps only its commitment, so a grant costs 112 bytes of state instead of
//! about 3.2 KB. Once a row is revoked, shredded or expired, holders stop
//! serving its capsule.

use super::content_id::ContentKey;
use super::ids::ObjectKey;
use super::limits::Profile;
use super::segment::commit_object;
use crate::hash::hash_fields_bytes;
use crate::hpke::{HpkeEnvelope, HpkeKeyPair};

/// Domain tag for unlinkable grant tags: `H(BDLM_BUD_GRANT_V1 ‖ nft_id ‖ grant_nonce)`.
const GRANT_TAG_DOMAIN: &[u8] = b"BDLM_BUD_GRANT_V1";

/// Domain tag for the revocation lock `H(domain ‖ grant_tag ‖ revoke_secret)`.
const GRANT_REVOKE_DOMAIN: &[u8] = b"BDLM_BUD_GRANT_REVOKE_V2";

/// Domain tag deriving the X-Wing key a link secret opens.
#[cfg(test)]
const GRANT_LINK_DOMAIN: &[u8] = b"BDLM_BUD_GRANT_LINK_V1";

/// The exact size of a grant row on chain.
pub const GRANT_ROW_BYTES: usize = 112;

/// Magic prefix of an encoded capsule.
const CAPSULE_MAGIC: [u8; 4] = *b"BGC1";

/// Upper bound on an encoded capsule carried by `IssueViewGrant` (32 KiB).
const MAX_CAPSULE_BYTES: usize = 32 * 1024;

/// Most key release board members one capsule can name.
const MAX_BOARD_MEMBERS: usize = 16;

/// Upper bound on one sealed board share.
const MAX_BOARD_SHARE_BYTES: usize = 4096;

/// Exact wire length of a direct key package: the 6-byte suite header, the
/// 1,120-byte X-Wing encapsulation, the 64-byte plaintext and the 16-byte tag.
const DIRECT_KEY_PACKAGE_BYTES: usize =
    6 + crate::hpke::HPKE_ENCAPPED_KEY_LEN + super::keys::KEYPKG_PLAINTEXT_LEN + 16;

/// Length of the key package a board capsule wraps under its mask: the
/// 64-byte plaintext and a 16-byte tag.
pub const BOARD_WRAPPED_KEY_BYTES: usize = super::keys::KEYPKG_PLAINTEXT_LEN + 16;

const CAPSULE_DIRECT: u8 = 1;
const CAPSULE_BOARD: u8 = 2;

/// Compute the unlinkable 32-byte grant tag from `(nft_id, grant_nonce)`.
#[must_use]
pub fn compute_grant_tag(nft_id: &[u8; 32], grant_nonce: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[GRANT_TAG_DOMAIN, nft_id, grant_nonce])
}

/// The revocation lock a row stores: the digest of the secret that revokes it,
/// bound to the row's own tag so one secret never opens another row.
#[must_use]
pub fn revoke_lock(grant_tag: &[u8; 32], revoke_secret: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[GRANT_REVOKE_DOMAIN, grant_tag, revoke_secret])
}

/// The X-Wing key pair a link secret opens: the "whoever holds the link" mode
/// seals the capsule to it, and the secret travels after the link's `#`.
///
/// # Errors
///
/// Returns [`GrantBudError::InvalidKeyPackage`] if key derivation fails.
#[cfg(test)]
fn link_receive_key(link_secret: &[u8; 32]) -> Result<HpkeKeyPair, GrantBudError> {
    let seed = hash_fields_bytes(&[GRANT_LINK_DOMAIN, link_secret]);
    HpkeKeyPair::from_seed(&seed).map_err(|_| GrantBudError::InvalidKeyPackage)
}

/// The policy bits of a grant row.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct GrantPolicy(pub u32);

impl GrantPolicy {
    /// A direct grant: no bit set.
    pub const DIRECT: Self = Self(0);
    /// The capsule is released once; the first valid claim consumes the row.
    pub const ONCE: Self = Self(1);
    /// The capsule is escrowed with the key release board.
    pub const BOARD: Self = Self(1 << 1);
    /// The grant settles a sale.
    pub const SALE: Self = Self(1 << 2);
    /// The board releases the capsule only after a time condition.
    pub const TIMELOCK: Self = Self(1 << 3);

    const KNOWN: u32 = 0b1111;

    /// The raw bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Both policies' bits.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every bit of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Refuse unknown bits, and a once or time-locked release without the
    /// board: only the board can release a capsule while its owner is away.
    ///
    /// # Errors
    ///
    /// [`GrantBudError::UnknownPolicy`] or [`GrantBudError::PolicyNeedsBoard`].
    pub const fn validate(self) -> Result<(), GrantBudError> {
        if self.0 & !Self::KNOWN != 0 {
            return Err(GrantBudError::UnknownPolicy);
        }
        let needs_board = self.contains(Self::ONCE) || self.contains(Self::TIMELOCK);
        if needs_board && !self.contains(Self::BOARD) {
            return Err(GrantBudError::PolicyNeedsBoard);
        }
        Ok(())
    }
}

/// The on-chain grant row. It carries no content identifier and no account
/// address; see the module table for its 112-byte layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GrantRow {
    /// `H(BDLM_BUD_GRANT_V1 ‖ nft_id ‖ grant_nonce)`.
    pub grant_tag: [u8; 32],
    /// `H(BDLM_BUD_GRANT_REVOKE_V2 ‖ grant_tag ‖ revoke_secret)`.
    pub revoke_lock: [u8; 32],
    /// The capsule's B.U.D. commitment ([`capsule_commitment`]).
    pub capsule: [u8; 32],
    /// The epoch the grant stops at.
    pub expires_at_epoch: u64,
    /// `ONCE`, `BOARD`, `SALE` and `TIMELOCK` bits.
    pub policy: GrantPolicy,
    /// The epoch from which the board releases a `TIMELOCK` capsule; zero
    /// for every other.
    pub opens_at_epoch: u32,
}

/// Errors refused when issuing, revoking or opening a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantBudError {
    /// `expires_at_epoch` is at or before the current epoch.
    ExpiredGrant,
    /// `grant_tag` is live or was revoked before its end.
    DuplicateOrRevokedTag,
    /// `grant_tag` names no live grant.
    UnknownGrant,
    /// The registry holds as many grants as it may.
    TableFull,
    /// The key package is not an exact X-Wing (`0x647a`) envelope, or does not open.
    InvalidKeyPackage,
    /// `grant_tag` is not `H(BDLM_BUD_GRANT_V1 ‖ nft_id ‖ grant_nonce)`.
    InvalidGrantTag,
    /// The revealed secret does not open the row's lock.
    WrongRevokeSecret,
    /// The row has an all-zero tag, lock or capsule.
    ZeroField,
    /// An opening epoch on a row that is not time-locked.
    ReservedNotZero,
    /// A time lock that is over at issue, that opens after the grant ends, or
    /// that names no epoch.
    BadTimeLock,
    /// The time lock is not over.
    NotOpenYet,
    /// A policy bit no release path knows.
    UnknownPolicy,
    /// `ONCE` or `TIMELOCK` without `BOARD`.
    PolicyNeedsBoard,
    /// The capsule bytes are malformed or too large.
    InvalidCapsule,
    /// The capsule bytes do not hash to the row's commitment, or their kind
    /// does not fit the row's policy.
    CapsuleMismatch,
    /// A serialized row is not exactly [`GRANT_ROW_BYTES`] long.
    MalformedRow,
}

impl GrantRow {
    /// The row in its 112-byte chain form: three 32-byte fields, then the
    /// expiry, the policy and the opening epoch, little-endian.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; GRANT_ROW_BYTES] {
        let mut out = [0u8; GRANT_ROW_BYTES];
        let fields: [&[u8]; 6] = [
            &self.grant_tag,
            &self.revoke_lock,
            &self.capsule,
            &self.expires_at_epoch.to_le_bytes(),
            &self.policy.0.to_le_bytes(),
            &self.opens_at_epoch.to_le_bytes(),
        ];
        let mut at = 0usize;
        for field in fields {
            if let Some(dst) = out.get_mut(at..at + field.len()) {
                dst.copy_from_slice(field);
            }
            at += field.len();
        }
        out
    }

    /// Parse the 112-byte chain form.
    ///
    /// # Errors
    ///
    /// [`GrantBudError::MalformedRow`] if the length is wrong, or
    /// [`GrantBudError::ReservedNotZero`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GrantBudError> {
        if bytes.len() != GRANT_ROW_BYTES {
            return Err(GrantBudError::MalformedRow);
        }
        let take32 = |at: usize| -> [u8; 32] {
            let mut out = [0u8; 32];
            if let Some(src) = bytes.get(at..at + 32) {
                out.copy_from_slice(src);
            }
            out
        };
        let mut word8 = [0u8; 8];
        let mut policy = [0u8; 4];
        let mut opens = [0u8; 4];
        if let (Some(e), Some(p), Some(r)) =
            (bytes.get(96..104), bytes.get(104..108), bytes.get(108..112))
        {
            word8.copy_from_slice(e);
            policy.copy_from_slice(p);
            opens.copy_from_slice(r);
        }
        let row = Self {
            grant_tag: take32(0),
            revoke_lock: take32(32),
            capsule: take32(64),
            expires_at_epoch: u64::from_le_bytes(word8),
            policy: GrantPolicy(u32::from_le_bytes(policy)),
            opens_at_epoch: u32::from_le_bytes(opens),
        };
        if row.opens_at_epoch != 0 && !row.policy.contains(GrantPolicy::TIMELOCK) {
            return Err(GrantBudError::ReservedNotZero);
        }
        Ok(row)
    }

    /// Check the row's own fields at `current_epoch`, before any state write.
    ///
    /// # Errors
    ///
    /// Returns [`GrantBudError`] for an expired row, a zero tag, lock or capsule,
    /// an opening epoch without `TIMELOCK` or a policy no release path knows.
    pub fn validate_for_issue(&self, current_epoch: u64) -> Result<(), GrantBudError> {
        if self.expires_at_epoch <= current_epoch {
            return Err(GrantBudError::ExpiredGrant);
        }
        if self.grant_tag == [0u8; 32] || self.revoke_lock == [0u8; 32] || self.capsule == [0u8; 32]
        {
            return Err(GrantBudError::ZeroField);
        }
        if self.opens_at_epoch != 0 && !self.policy.contains(GrantPolicy::TIMELOCK) {
            return Err(GrantBudError::ReservedNotZero);
        }
        self.policy.validate()
    }

    /// Check that a time-locked row opens after `current_epoch` and before it
    /// ends.
    ///
    /// # Errors
    ///
    /// [`GrantBudError::BadTimeLock`].
    pub fn check_time_lock(&self, current_epoch: u64) -> Result<(), GrantBudError> {
        let opens = u64::from(self.opens_at_epoch);
        let locked = self.policy.contains(GrantPolicy::TIMELOCK);
        if locked && (opens <= current_epoch || opens >= self.expires_at_epoch) {
            return Err(GrantBudError::BadTimeLock);
        }
        Ok(())
    }

    /// Check a revealed revocation secret against the row's lock.
    ///
    /// # Errors
    ///
    /// [`GrantBudError::WrongRevokeSecret`] if the secret does not open it.
    pub fn verify_revocation(&self, revoke_secret: &[u8; 32]) -> Result<(), GrantBudError> {
        if revoke_lock(&self.grant_tag, revoke_secret) == self.revoke_lock {
            Ok(())
        } else {
            Err(GrantBudError::WrongRevokeSecret)
        }
    }
}

/// One board member's share of a capsule's mask, sealed to the member's
/// receive key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardShare {
    /// The member's account.
    pub member: [u8; 32],
    /// The share, sealed to the member's X-Wing (`0x647a`) receive key.
    pub sealed: Vec<u8>,
}

/// A grant capsule: a small B.U.D. object the row commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capsule {
    /// The object commitment and content key sealed to one X-Wing key: the
    /// grantee's receive key, a link key (`link_receive_key`) or a group key.
    Direct {
        /// Exactly `DIRECT_KEY_PACKAGE_BYTES` of X-Wing envelope.
        key_package: Vec<u8>,
    },
    /// Board escrow: a 32-byte mask split into shares, each sealed to one
    /// member, and the key package wrapped under a key derived from the mask.
    Board {
        /// Shares needed to rebuild the mask.
        threshold: u8,
        /// One share per member, in ascending member order.
        shares: Vec<BoardShare>,
        /// The key package wrapped under the mask ([`BOARD_WRAPPED_KEY_BYTES`]).
        wrapped_key: Vec<u8>,
    },
}

impl Capsule {
    /// Seal `(object, content_key)` to `receive_public` for `grant_tag`.
    ///
    /// # Errors
    ///
    /// [`GrantBudError::InvalidKeyPackage`] if the receive key is invalid.
    pub fn direct(
        receive_public: &[u8],
        grant_tag: &[u8; 32],
        object: &ObjectKey,
        content_key: &ContentKey,
    ) -> Result<Self, GrantBudError> {
        let key_package =
            super::keys::seal_key_package(receive_public, grant_tag, object, content_key)
                .map_err(|_| GrantBudError::InvalidKeyPackage)?;
        Ok(Self::Direct { key_package })
    }

    /// Open a direct capsule with the receive key it was sealed to.
    ///
    /// # Errors
    ///
    /// [`GrantBudError::InvalidKeyPackage`] if the capsule is not direct or
    /// does not open with `receive_key` and `grant_tag`.
    pub fn open_direct(
        &self,
        receive_key: &HpkeKeyPair,
        grant_tag: &[u8; 32],
    ) -> Result<(ObjectKey, ContentKey), GrantBudError> {
        match self {
            Self::Direct { key_package } => {
                super::keys::open_key_package(receive_key, grant_tag, key_package)
                    .map_err(|_| GrantBudError::InvalidKeyPackage)
            }
            Self::Board { .. } => Err(GrantBudError::InvalidKeyPackage),
        }
    }

    /// Whether this capsule needs the board to release.
    #[must_use]
    pub const fn is_board(&self) -> bool {
        matches!(self, Self::Board { .. })
    }

    /// The capsule's bytes: `BGC1`, a kind byte, then the body.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + DIRECT_KEY_PACKAGE_BYTES);
        out.extend_from_slice(&CAPSULE_MAGIC);
        match self {
            Self::Direct { key_package } => {
                out.push(CAPSULE_DIRECT);
                out.extend_from_slice(key_package);
            }
            Self::Board {
                threshold,
                shares,
                wrapped_key,
            } => {
                out.push(CAPSULE_BOARD);
                out.push(*threshold);
                out.push(u8::try_from(shares.len()).unwrap_or(u8::MAX));
                for share in shares {
                    out.extend_from_slice(&share.member);
                    let len = u16::try_from(share.sealed.len()).unwrap_or(u16::MAX);
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(&share.sealed);
                }
                out.extend_from_slice(wrapped_key);
            }
        }
        out
    }

    /// Parse and check a capsule: an exact direct envelope, or a board body
    /// with `1 <= threshold <= members <= MAX_BOARD_MEMBERS`, members in
    /// strictly ascending order and every share an X-Wing envelope.
    ///
    /// # Errors
    ///
    /// [`GrantBudError::InvalidCapsule`] or [`GrantBudError::InvalidKeyPackage`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GrantBudError> {
        if bytes.len() > MAX_CAPSULE_BYTES {
            return Err(GrantBudError::InvalidCapsule);
        }
        let body = bytes
            .strip_prefix(&CAPSULE_MAGIC)
            .ok_or(GrantBudError::InvalidCapsule)?;
        let (&kind, body) = body.split_first().ok_or(GrantBudError::InvalidCapsule)?;
        match kind {
            CAPSULE_DIRECT => {
                if body.len() != DIRECT_KEY_PACKAGE_BYTES {
                    return Err(GrantBudError::InvalidKeyPackage);
                }
                HpkeEnvelope::from_bytes(body).map_err(|_| GrantBudError::InvalidKeyPackage)?;
                Ok(Self::Direct {
                    key_package: body.to_vec(),
                })
            }
            CAPSULE_BOARD => Self::board_from_body(body),
            _ => Err(GrantBudError::InvalidCapsule),
        }
    }

    fn board_from_body(body: &[u8]) -> Result<Self, GrantBudError> {
        let (&threshold, rest) = body.split_first().ok_or(GrantBudError::InvalidCapsule)?;
        let (&count, mut rest) = rest.split_first().ok_or(GrantBudError::InvalidCapsule)?;
        let count = usize::from(count);
        if threshold == 0 || usize::from(threshold) > count || count > MAX_BOARD_MEMBERS {
            return Err(GrantBudError::InvalidCapsule);
        }
        let mut shares: Vec<BoardShare> = Vec::with_capacity(count);
        for _ in 0..count {
            let (member, tail) = rest
                .split_first_chunk::<32>()
                .ok_or(GrantBudError::InvalidCapsule)?;
            let (len, tail) = tail
                .split_first_chunk::<2>()
                .ok_or(GrantBudError::InvalidCapsule)?;
            let len = usize::from(u16::from_le_bytes(*len));
            if len > MAX_BOARD_SHARE_BYTES {
                return Err(GrantBudError::InvalidCapsule);
            }
            let sealed = tail.get(..len).ok_or(GrantBudError::InvalidCapsule)?;
            HpkeEnvelope::from_bytes(sealed).map_err(|_| GrantBudError::InvalidCapsule)?;
            if shares.last().is_some_and(|prev| prev.member >= *member) {
                return Err(GrantBudError::InvalidCapsule);
            }
            shares.push(BoardShare {
                member: *member,
                sealed: sealed.to_vec(),
            });
            rest = tail.get(len..).ok_or(GrantBudError::InvalidCapsule)?;
        }
        if rest.len() != BOARD_WRAPPED_KEY_BYTES {
            return Err(GrantBudError::InvalidCapsule);
        }
        Ok(Self::Board {
            threshold,
            shares,
            wrapped_key: rest.to_vec(),
        })
    }
}

/// The capsule's B.U.D. object commitment: the commitment its bytes carry as
/// a public P0 object, so holders store and verify it like any other object.
#[must_use]
pub fn capsule_commitment(capsule_bytes: &[u8]) -> Option<[u8; 32]> {
    commit_object(capsule_bytes, &Profile::P0)
}

/// Check capsule bytes against a row: they must hash to the row's commitment,
/// parse, and be board escrow exactly when the row's policy says `BOARD`.
///
/// # Errors
///
/// [`GrantBudError::CapsuleMismatch`], or the parse error of [`Capsule::from_bytes`].
pub fn check_capsule(row: &GrantRow, capsule_bytes: &[u8]) -> Result<Capsule, GrantBudError> {
    if capsule_bytes.len() > MAX_CAPSULE_BYTES {
        return Err(GrantBudError::InvalidCapsule);
    }
    if capsule_commitment(capsule_bytes) != Some(row.capsule) {
        return Err(GrantBudError::CapsuleMismatch);
    }
    let capsule = Capsule::from_bytes(capsule_bytes)?;
    if capsule.is_board() != row.policy.contains(GrantPolicy::BOARD) {
        return Err(GrantBudError::CapsuleMismatch);
    }
    Ok(capsule)
}

/// What a grant is issued with besides its NFT and nonce.
#[derive(Debug, Clone)]
pub struct GrantTerms<'a> {
    /// The secret whose reveal revokes the grant.
    pub revoke_secret: &'a [u8; 32],
    /// The capsule the row commits to.
    pub capsule: &'a Capsule,
    /// The release policy.
    pub policy: GrantPolicy,
    /// The epoch the grant stops at.
    pub expires_at_epoch: u64,
    /// The epoch a `TIMELOCK` capsule opens at; zero for every other.
    pub opens_at_epoch: u32,
}

/// Build and check a row for `(nft_id, grant_nonce)` at `current_epoch`, with
/// the capsule bytes the issuing transaction carries.
///
/// # Errors
///
/// Returns [`GrantBudError`] if the row or its capsule fails its checks.
pub fn build_grant(
    nft_id: &[u8; 32],
    grant_nonce: &[u8; 32],
    terms: &GrantTerms<'_>,
    current_epoch: u64,
) -> Result<(GrantRow, Vec<u8>), GrantBudError> {
    let grant_tag = compute_grant_tag(nft_id, grant_nonce);
    let capsule_bytes = terms.capsule.to_bytes();
    let capsule = capsule_commitment(&capsule_bytes).ok_or(GrantBudError::InvalidCapsule)?;
    let row = GrantRow {
        grant_tag,
        revoke_lock: revoke_lock(&grant_tag, terms.revoke_secret),
        capsule,
        expires_at_epoch: terms.expires_at_epoch,
        policy: terms.policy,
        opens_at_epoch: terms.opens_at_epoch,
    };
    row.validate_for_issue(current_epoch)?;
    row.check_time_lock(current_epoch)?;
    check_capsule(&row, &capsule_bytes)?;
    Ok((row, capsule_bytes))
}

#[cfg(test)]
mod tests {
    use super::super::keys::{derive_grant_revoke_secret, derive_object_content_key};
    use super::*;

    fn direct_grant(nonce: u8, policy: GrantPolicy) -> (GrantRow, Vec<u8>, HpkeKeyPair, [u8; 32]) {
        let seed = [0x44u8; 32];
        let nft = [0x10u8; 32];
        let grant_nonce = [nonce; 32];
        let tag = compute_grant_tag(&nft, &grant_nonce);
        let grantee = HpkeKeyPair::from_seed(&[0x88u8; 32]).unwrap();
        let ck = derive_object_content_key(&seed, 1);
        let capsule = Capsule::direct(grantee.public_key(), &tag, &[0xab; 32], &ck).unwrap();
        let secret = derive_grant_revoke_secret(&seed, &nft, &grant_nonce);
        let (row, bytes) = build_grant(
            &nft,
            &grant_nonce,
            &GrantTerms {
                revoke_secret: &secret,
                capsule: &capsule,
                policy,
                expires_at_epoch: 50,
                opens_at_epoch: 0,
            },
            10,
        )
        .unwrap();
        (row, bytes, grantee, secret)
    }

    #[test]
    fn a_grant_row_is_112_bytes_on_chain_and_round_trips() {
        let (row, _, _, _) = direct_grant(1, GrantPolicy::SALE);
        let bytes = row.to_bytes();
        assert_eq!(bytes.len(), GRANT_ROW_BYTES);
        const _: () = assert!(GRANT_ROW_BYTES < 128);
        assert_eq!(GrantRow::from_bytes(&bytes), Ok(row));
        // The state serializes the same 112 bytes: no length prefix, no key.
        assert_eq!(bincode::serialize(&row).unwrap().len(), GRANT_ROW_BYTES);
        assert_eq!(
            GrantRow::from_bytes(&bytes[..111]),
            Err(GrantBudError::MalformedRow)
        );
        let mut reserved = bytes;
        reserved[111] = 1;
        assert_eq!(
            GrantRow::from_bytes(&reserved),
            Err(GrantBudError::ReservedNotZero)
        );
    }

    #[test]
    fn a_grant_row_with_a_zero_tag_is_refused_at_issue() {
        let (row, _, _, _) = direct_grant(3, GrantPolicy::DIRECT);
        row.validate_for_issue(10).unwrap();
        let mut zero_tag = row;
        zero_tag.grant_tag = [0u8; 32];
        assert_eq!(
            zero_tag.validate_for_issue(10),
            Err(GrantBudError::ZeroField)
        );
    }

    #[test]
    fn grant_rows_are_unlinkable_and_revoke_by_preimage() {
        let (row_1, capsule_1, grantee, secret_1) = direct_grant(1, GrantPolicy::DIRECT);
        let (row_2, _, _, secret_2) = direct_grant(2, GrantPolicy::DIRECT);
        assert_ne!(row_1.grant_tag, row_2.grant_tag);
        assert_ne!(row_1.revoke_lock, row_2.revoke_lock);
        assert_ne!(row_1.capsule, row_2.capsule);

        row_1.verify_revocation(&secret_1).unwrap();
        assert_eq!(
            row_1.verify_revocation(&secret_2),
            Err(GrantBudError::WrongRevokeSecret)
        );
        assert_eq!(
            row_1.validate_for_issue(50),
            Err(GrantBudError::ExpiredGrant)
        );

        let capsule = check_capsule(&row_1, &capsule_1).unwrap();
        let (object, _) = capsule.open_direct(&grantee, &row_1.grant_tag).unwrap();
        assert_eq!(object, [0xab; 32]);
        // The package is bound to its own tag.
        assert_eq!(
            capsule.open_direct(&grantee, &row_2.grant_tag),
            Err(GrantBudError::InvalidKeyPackage)
        );
        // Another row's capsule does not fit this row.
        let (_, capsule_2, _, _) = direct_grant(2, GrantPolicy::DIRECT);
        assert_eq!(
            check_capsule(&row_1, &capsule_2),
            Err(GrantBudError::CapsuleMismatch)
        );
    }

    #[test]
    fn capsules_refuse_padding_truncation_and_the_wrong_kind() {
        let (row, bytes, _, _) = direct_grant(3, GrantPolicy::DIRECT);
        let mut padded = bytes.clone();
        padded.push(0);
        assert_eq!(
            Capsule::from_bytes(&padded),
            Err(GrantBudError::InvalidKeyPackage)
        );
        assert_eq!(
            Capsule::from_bytes(&bytes[..bytes.len() - 1]),
            Err(GrantBudError::InvalidKeyPackage)
        );
        assert_eq!(
            Capsule::from_bytes(&bytes[1..]),
            Err(GrantBudError::InvalidCapsule)
        );
        // A row that says BOARD does not take a direct capsule.
        let mut board_row = row;
        board_row.policy = GrantPolicy::BOARD;
        assert_eq!(
            check_capsule(&board_row, &bytes),
            Err(GrantBudError::CapsuleMismatch)
        );

        // A board capsule parses with ascending members and refuses a repeat.
        let member_key = HpkeKeyPair::from_seed(&[0x31u8; 32]).unwrap();
        let share = HpkeEnvelope::seal(member_key.public_key(), b"share", b"", &[7u8; 33])
            .unwrap()
            .to_bytes();
        let board = |members: &[u8]| Capsule::Board {
            threshold: 2,
            shares: members
                .iter()
                .map(|m| BoardShare {
                    member: [*m; 32],
                    sealed: share.clone(),
                })
                .collect(),
            wrapped_key: vec![0x5a; BOARD_WRAPPED_KEY_BYTES],
        };
        let good = board(&[1, 2, 3]);
        assert_eq!(Capsule::from_bytes(&good.to_bytes()), Ok(good));
        assert_eq!(
            Capsule::from_bytes(&board(&[1, 1, 3]).to_bytes()),
            Err(GrantBudError::InvalidCapsule)
        );
        assert_eq!(
            Capsule::from_bytes(&board(&[1]).to_bytes()),
            Err(GrantBudError::InvalidCapsule),
            "the threshold cannot exceed the members"
        );
    }

    #[test]
    fn policies_refuse_unknown_bits_and_unescrowed_once_releases() {
        assert_eq!(
            GrantPolicy(1 << 9).validate(),
            Err(GrantBudError::UnknownPolicy)
        );
        assert_eq!(
            GrantPolicy::ONCE.validate(),
            Err(GrantBudError::PolicyNeedsBoard)
        );
        assert_eq!(
            GrantPolicy::TIMELOCK.validate(),
            Err(GrantBudError::PolicyNeedsBoard)
        );
        GrantPolicy::ONCE
            .with(GrantPolicy::BOARD)
            .validate()
            .unwrap();
        GrantPolicy::SALE.validate().unwrap();
        GrantPolicy::DIRECT.validate().unwrap();
    }

    #[test]
    fn a_link_secret_opens_the_capsule_sealed_to_it() {
        let secret = [0x61u8; 32];
        let link = link_receive_key(&secret).unwrap();
        let tag = compute_grant_tag(&[1; 32], &[2; 32]);
        let ck = ContentKey([9; 32]);
        let capsule = Capsule::direct(link.public_key(), &tag, &[3; 32], &ck).unwrap();
        let again = link_receive_key(&secret).unwrap();
        assert_eq!(capsule.open_direct(&again, &tag).unwrap(), ([3; 32], ck));
        let other = link_receive_key(&[0x62; 32]).unwrap();
        assert!(capsule.open_direct(&other, &tag).is_err());
    }
}
