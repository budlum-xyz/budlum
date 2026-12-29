//! A wallet's data: the Data Root, the keys under it, and the catalog.
//!
//! The Data Root is `KDF(seed, "bud/data-root/v1")` over the wallet's
//! 32-byte seed (the entropy its 24 words encode). It is the root of the data
//! keys only and grants no spending authority, so data recovery can be handed
//! to guardians, a read-only device can be given data access, and data keys
//! rotate apart from spending keys. Under it:
//!
//! | key | derivation |
//! |---|---|
//! | content key | `KDF(data root, device ‖ object index)`, one per object |
//! | catalog tag | `KDF(data root, "catalog-tag")`, where the chain points at the latest catalog |
//! | catalog key | `KDF(data root, "catalog-key")`, the content key of every catalog version |
//! | receive seed | `KDF(data root, "receive")`, the seed of the X-Wing pair others seal grants to |
//! | vault key | `KDF(data root, passphrase)`, for a folder a stolen seed alone does not open |
//!
//! The device id enters the content key, so two devices never hand out the
//! same object index under one key.
//!
//! **Guardian shares** guard against a lost seed: the Data Root is split
//! `t`-of-`n` with Shamir over GF(2^8) (`DataRoot::guardian_shares`) and
//! handed to people and devices the user picks. `t` of them rebuild the
//! Data Root (`DataRoot::recover`) and with it every data key; they never
//! rebuild the seed, so no guardian set can spend. Each share carries a
//! 16-byte check of the root it came from, so shares of two roots never mix
//! and a short set is refused rather than answered with a wrong root.
//!
//! The catalog says what is where: the objects (index, commitment, name,
//! kind, derivation path), the grants given and received. It is itself a
//! sealed B.U.D. object, and each version names the previous one in BOF-1's
//! `prev_object`. Every device writes only its own append-only log, and
//! [`Catalog::merge`] is deterministic: the same logs give the same catalog
//! on every device, in any order of merging. The chain keeps one pointer per
//! catalog tag (`BudTx::SetCatalog`), so a new device holding only the seed
//! derives the tag, reads the pointer, opens the catalog and reaches every
//! object.
//!
//! KDF is the length-prefixed SHA-256 of [`hash_fields_bytes`]; the wallet
//! core derives the same bytes, and the vectors in the tests pin them.

use super::bof1::{Flags, Object};
use super::content_id::ContentKey;
use super::film::FilmName;
use super::ids::ObjectKey;
use super::meter::Meter;
use super::seal::{open_sealed_object, seal_object, SealBudError, SEAL_SALT_LEN};
use crate::hash::{hash_fields_bytes, FieldsHasher};
use crate::hpke::{HpkeError, HpkeKeyPair};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

/// Domain of the Data Root.
const DATA_ROOT_TAG: &[u8] = b"bud/data-root/v1";
/// Domain of an object's content key.
const CONTENT_KEY_TAG: &[u8] = b"bud/content-key/v1";
/// Domain of the catalog tag.
const CATALOG_TAG_TAG: &[u8] = b"bud/catalog-tag/v1";
/// Domain of the catalog key.
const CATALOG_KEY_TAG: &[u8] = b"bud/catalog-key/v1";
/// Domain of the seed of the recovery box's receive pair.
const RECOVERY_SEED_TAG: &[u8] = b"bud/recovery/v1";
/// Domain of the root of the recovery box's tags.
const RECOVERY_NAME_TAG: &[u8] = b"bud/recovery-name/v1";
/// Domain of the receive seed.
const RECEIVE_SEED_TAG: &[u8] = b"bud/receive/v1";
/// Domain of a vault key.
#[cfg(test)]
const VAULT_KEY_TAG: &[u8] = b"bud/vault-key/v1";
/// Domain of an object's sealing salt.
const SEAL_SALT_TAG: &[u8] = b"bud/seal-salt/v1";
/// Domain of a sealed NFT's metadata commitment.
const NFT_META_TAG: &[u8] = b"bud/nft-meta/v1";

/// The catalog format version this module writes and reads.
const CATALOG_VERSION: u16 = 1;

/// The most operations one catalog carries across all devices.
const MAX_CATALOG_OPS: usize = 1 << 20;

/// The root of a wallet's data keys. Zeroed on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct DataRoot([u8; 32]);

impl core::fmt::Debug for DataRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DataRoot(..)")
    }
}

impl Drop for DataRoot {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl DataRoot {
    /// The Data Root of a wallet seed: the 32-byte entropy of its words.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(hash_fields_bytes(&[DATA_ROOT_TAG, seed]))
    }

    /// A key under `domain` for `name`.
    pub(crate) fn derive(&self, domain: &[u8], name: &[u8]) -> [u8; 32] {
        hash_fields_bytes(&[domain, &self.0, name])
    }

    /// The content key of object `index` written by `device`.
    #[must_use]
    pub fn content_key(&self, device: u32, index: u64) -> ContentKey {
        ContentKey(hash_fields_bytes(&[
            CONTENT_KEY_TAG,
            &self.0,
            &device.to_le_bytes(),
            &index.to_le_bytes(),
        ]))
    }

    /// The tag the chain's catalog pointer is kept under.
    #[must_use]
    pub fn catalog_tag(&self) -> [u8; 32] {
        hash_fields_bytes(&[CATALOG_TAG_TAG, &self.0])
    }

    /// The content key every catalog version is sealed under. Each version
    /// draws its own salt, so versions share no AEAD key or nonce.
    #[must_use]
    pub fn catalog_key(&self) -> ContentKey {
        ContentKey(hash_fields_bytes(&[CATALOG_KEY_TAG, &self.0]))
    }

    /// The seed of the X-Wing pair others seal grants to.
    #[must_use]
    fn receive_seed(&self) -> [u8; 32] {
        hash_fields_bytes(&[RECEIVE_SEED_TAG, &self.0])
    }

    /// The secret whose reveal revokes the grant `(nft_id, grant_nonce)`.
    /// The row stores only its lock; the owner rederives it from the seed.
    #[must_use]
    pub fn revoke_secret(&self, nft_id: &[u8; 32], grant_nonce: &[u8; 32]) -> [u8; 32] {
        super::keys::derive_grant_revoke_secret(&self.0, nft_id, grant_nonce)
    }

    /// The X-Wing pair others seal grants to, from `Self::receive_seed`.
    ///
    /// # Errors
    ///
    /// [`HpkeError`] if the seed does not make a key (it always does: the
    /// seed is the 32 bytes X-Wing takes).
    pub fn receive_key(&self) -> Result<HpkeKeyPair, HpkeError> {
        HpkeKeyPair::from_seed(&self.receive_seed())
    }

    /// The sealing salt of object `index` written by `device` over
    /// `content`. The same content at the same path seals to the same
    /// object, so an interrupted upload is resumed from the file alone;
    /// other content at a reused path draws another salt, so a key and
    /// salt never seal two plaintexts.
    #[must_use]
    pub fn seal_salt(&self, device: u32, index: u64, content: &[u8]) -> [u8; SEAL_SALT_LEN] {
        hash_fields_bytes(&[
            SEAL_SALT_TAG,
            &self.0,
            &device.to_le_bytes(),
            &index.to_le_bytes(),
            content,
        ])
    }

    /// [`Self::seal_salt`] of content read from `reader`, `len` bytes long,
    /// without holding it.
    ///
    /// # Errors
    ///
    /// The reader's error, or [`std::io::ErrorKind::InvalidData`] when it
    /// ends before or after `len` bytes.
    pub fn seal_salt_stream<R: std::io::Read>(
        &self,
        device: u32,
        index: u64,
        len: u64,
        mut reader: R,
    ) -> std::io::Result<[u8; SEAL_SALT_LEN]> {
        let mut h = FieldsHasher::new();
        h.field(SEAL_SALT_TAG);
        h.field(&self.0);
        h.field(&device.to_le_bytes());
        h.field(&index.to_le_bytes());
        h.begin(len);
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if !h.update(buf.get(..n).unwrap_or_default()) {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
        }
        h.finish()
            .ok_or_else(|| std::io::ErrorKind::InvalidData.into())
    }

    /// The metadata commitment of a sealed NFT minted over `object` under
    /// `name`. Keyed by the root, so it says nothing to anyone else.
    #[must_use]
    pub fn nft_meta_commitment(&self, object: &ObjectKey, name: &str) -> [u8; 32] {
        hash_fields_bytes(&[NFT_META_TAG, &self.0, object, name.as_bytes()])
    }

    /// The pair the recovery box is sealed to. A device keeps the public
    /// half: it writes the box and cannot open it.
    ///
    /// # Errors
    ///
    /// [`HpkeError`] if the derived seed is refused.
    pub fn recovery_key(&self) -> Result<HpkeKeyPair, HpkeError> {
        HpkeKeyPair::from_seed(&hash_fields_bytes(&[RECOVERY_SEED_TAG, &self.0]))
    }

    /// The root of the recovery box's tags and volume keys. Devices keep it.
    #[must_use]
    pub fn recovery_name(&self) -> [u8; 32] {
        hash_fields_bytes(&[RECOVERY_NAME_TAG, &self.0])
    }

    /// The root a person writes down, sealed, on the recovery sheet.
    #[must_use]
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0)
    }

    /// The root a recovery sheet held.
    #[must_use]
    pub const fn from_bytes(root: [u8; 32]) -> Self {
        Self(root)
    }

    /// The key of a vault opened by `passphrase` on top of the seed.
    #[must_use]
    #[cfg(test)]
    fn vault_key(&self, passphrase: &[u8]) -> ContentKey {
        ContentKey(hash_fields_bytes(&[VAULT_KEY_TAG, &self.0, passphrase]))
    }

    fn guardian_check(&self) -> [u8; 16] {
        let digest = hash_fields_bytes(&[GUARDIAN_CHECK_TAG, &self.0]);
        let mut check = [0u8; 16];
        check.iter_mut().zip(digest).for_each(|(o, d)| *o = d);
        check
    }

    /// Split the Data Root into `count` guardian shares, any `threshold` of
    /// which rebuild it. `fill` supplies the polynomial's coefficients: the
    /// OS generator in a wallet, a fixed stream in tests.
    ///
    /// # Errors
    ///
    /// [`GuardianError::BadThreshold`] unless `2 <= threshold <= count < 255`.
    pub fn guardian_shares(
        &self,
        threshold: u8,
        count: u8,
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> Result<Vec<GuardianShare>, GuardianError> {
        if threshold < 2 || threshold > count || count == u8::MAX {
            return Err(GuardianError::BadThreshold);
        }
        let xs: Vec<u8> = (1..=count).collect();
        let check = self.guardian_check();
        let shares = super::shamir::split(&self.0, threshold, &xs, fill)
            .map_err(|_| GuardianError::BadThreshold)?;
        Ok(shares
            .iter()
            .map(|s| GuardianShare {
                threshold,
                x: s.x,
                y: s.y,
                check,
            })
            .collect())
    }

    /// Rebuild a Data Root from its guardian shares. The seed stays out of
    /// reach: the root is a one-way derivation of it.
    ///
    /// # Errors
    ///
    /// [`GuardianError`] for shares of different roots, fewer than the
    /// threshold, or a set that does not rebuild the root its check names.
    pub fn recover(shares: &[GuardianShare]) -> Result<Self, GuardianError> {
        let first = shares
            .first()
            .ok_or(GuardianError::TooFew { have: 0, need: 2 })?;
        if shares
            .iter()
            .any(|s| s.check != first.check || s.threshold != first.threshold)
        {
            return Err(GuardianError::Mixed);
        }
        if shares.len() < usize::from(first.threshold) {
            return Err(GuardianError::TooFew {
                have: shares.len(),
                need: first.threshold,
            });
        }
        let points: Vec<super::shamir::Share> = shares
            .iter()
            .map(|s| super::shamir::Share { x: s.x, y: s.y })
            .collect();
        let root = Self(super::shamir::combine(&points).map_err(|_| GuardianError::WrongShares)?);
        if root.guardian_check() != first.check {
            return Err(GuardianError::WrongShares);
        }
        Ok(root)
    }
}

/// Domain of a guardian share's root check.
const GUARDIAN_CHECK_TAG: &[u8] = b"bud/guardian-check/v1";

/// The guardian share format this module writes and reads.
const GUARDIAN_SHARE_VERSION: u8 = 1;

/// A guardian share's encoded length: version, threshold, point, value and
/// the root check.
const GUARDIAN_SHARE_LEN: usize = 3 + 32 + 16;

/// One guardian's share of a Data Root. Zeroed on drop.
#[derive(Clone, PartialEq, Eq, zeroize::ZeroizeOnDrop)]
pub struct GuardianShare {
    /// Shares needed to rebuild the root.
    pub threshold: u8,
    /// The share's evaluation point.
    pub x: u8,
    /// The share's value.
    pub y: [u8; 32],
    /// The first 16 bytes of `H(tag, root)`: which root the share is of.
    pub check: [u8; 16],
}

impl core::fmt::Debug for GuardianShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "GuardianShare {{ threshold: {}, x: {}, .. }}",
            self.threshold, self.x
        )
    }
}

impl GuardianShare {
    /// The share's bytes: version, threshold, point, value, check.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; GUARDIAN_SHARE_LEN] {
        let mut out = [0u8; GUARDIAN_SHARE_LEN];
        out[0] = GUARDIAN_SHARE_VERSION;
        out[1] = self.threshold;
        out[2] = self.x;
        out[3..35].copy_from_slice(&self.y);
        out[35..].copy_from_slice(&self.check);
        out
    }

    /// Parse a share.
    ///
    /// # Errors
    ///
    /// [`GuardianError::Malformed`] for another length, version, a zero
    /// point or a zero threshold.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GuardianError> {
        let bytes: &[u8; GUARDIAN_SHARE_LEN] =
            bytes.try_into().map_err(|_| GuardianError::Malformed)?;
        if bytes[0] != GUARDIAN_SHARE_VERSION || bytes[1] == 0 || bytes[2] == 0 {
            return Err(GuardianError::Malformed);
        }
        let mut y = [0u8; 32];
        y.copy_from_slice(&bytes[3..35]);
        let mut check = [0u8; 16];
        check.copy_from_slice(&bytes[35..]);
        Ok(Self {
            threshold: bytes[1],
            x: bytes[2],
            y,
            check,
        })
    }
}

/// Why guardian sharing or recovery failed.
///
/// Convenience: the refusal of `guardian_shares`, which
/// `crates/wallet-core/src/data_root.rs` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GuardianError {
    /// A threshold below two, above the share count, or a count of 255.
    #[error("guardian shares need 2 <= threshold <= count < 255")]
    BadThreshold,
    /// A share's bytes do not parse.
    #[error("a guardian share does not parse")]
    Malformed,
    /// The shares are of different roots or thresholds.
    #[error("the shares are of different roots")]
    Mixed,
    /// Fewer shares than the threshold.
    #[error("{have} shares of the {need} recovery needs")]
    TooFew {
        /// Shares given.
        have: usize,
        /// Shares needed.
        need: u8,
    },
    /// The rebuilt root fails its check: a share is wrong.
    #[error("the shares do not rebuild their root")]
    WrongShares,
}

/// How an object is seen on chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EntryVisibility {
    /// Sealed: the owner and whoever holds a grant open it.
    Sealed,
    /// Public: anyone reads it.
    Public,
}

/// One object of the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    /// The device that wrote it.
    pub device: u32,
    /// Its index on that device: with the device, the derivation path of
    /// its content key. Unused for a public object.
    pub index: u64,
    /// The object commitment.
    pub object: ObjectKey,
    /// The name the user gave it.
    pub name: String,
    /// What it holds, as a media type (`text/plain`, `image/png`, ...).
    pub kind: String,
    /// Sealed or public.
    pub visibility: EntryVisibility,
    /// The content length in bytes.
    pub len: u64,
    /// The `SocialFi` NFT minted over it, if any.
    pub nft: Option<u64>,
}

/// One grant the wallet gave or received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogGrant {
    /// The unlinkable grant tag.
    pub grant_tag: [u8; 32],
    /// The object it opens.
    pub object: ObjectKey,
    /// A note the user keeps: whom it was given to, or who gave it.
    pub note: String,
    /// The last epoch it holds.
    pub until_epoch: u64,
    /// What a given grant hangs on: with the Data Root it rederives the
    /// revocation secret. None for a received grant.
    #[serde(default)]
    pub origin: Option<GrantOrigin>,
    /// The capsule of a received grant: the wallet's receive key opens the
    /// content key from it. None for a given grant.
    #[serde(default)]
    pub capsule: Option<Vec<u8>>,
}

/// The NFT and nonce a given grant hangs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantOrigin {
    /// The 32-byte B.U.D. id of the NFT.
    pub nft: [u8; 32],
    /// The grant's nonce.
    pub grant_nonce: [u8; 32],
}

/// One operation of a device's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CatalogOp {
    /// An object was added.
    Add(CatalogEntry),
    /// An object left the wallet (deleted, or expired and let go).
    Remove {
        /// The object.
        object: ObjectKey,
    },
    /// An object was replaced by another holding the same or new content
    /// (`publish`, `reseal`, a rebind): the entry moves to the new object.
    Move {
        /// The object before.
        from: ObjectKey,
        /// The entry after.
        to: CatalogEntry,
    },
    /// A grant was given.
    GrantGiven(CatalogGrant),
    /// A grant was received.
    GrantReceived(CatalogGrant),
    /// A grant was revoked.
    GrantRevoked {
        /// The grant tag.
        grant_tag: [u8; 32],
    },
    /// What a sealed content is called in a video and what its own video
    /// leans on. Only this log says so: the chain sees neither.
    Leans {
        /// The object.
        object: ObjectKey,
        /// The content's name in a video's cover.
        name: FilmName,
        /// The objects it is played with; none when it stands alone.
        sources: Vec<ObjectKey>,
    },
    /// A row of a circle's journal.
    Circle(crate::circle_book::CircleOp),
    /// What the device had read of the other logs before its next operation:
    /// each one's length, for those that grew since the last such line. An
    /// operation follows everything its device had seen.
    Seen(BTreeMap<u32, u64>),
}

///
/// Why a catalog does not open or does not take an operation.
///
/// Convenience: the error of `Catalog`'s decode and open, which
/// `src/bin/support/storage_cli.rs` calls.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogError {
    /// The sealed catalog object did not open.
    #[error("the catalog object does not open: {0:?}")]
    Seal(SealBudError),
    /// The plaintext is not a catalog of this version.
    #[error("the catalog bytes are malformed")]
    Malformed,
    /// More operations than `MAX_CATALOG_OPS`.
    #[error("the catalog holds more operations than it may")]
    TooLarge,
    /// A content an older object leans on left the wallet.
    #[error("a content it leans on left the wallet")]
    SourceGone,
}

/// The wallet catalog: one append-only log per device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    /// Format version.
    pub version: u16,
    /// Each device's log, in the order the device wrote it.
    pub logs: BTreeMap<u32, Vec<CatalogOp>>,
}

/// What [`Catalog::view`] folds the logs into.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogView {
    /// The objects the wallet holds, by commitment.
    pub entries: BTreeMap<ObjectKey, CatalogEntry>,
    /// Grants given and not revoked, by tag.
    pub given: BTreeMap<[u8; 32], CatalogGrant>,
    /// Grants received and not revoked, by tag.
    pub received: BTreeMap<[u8; 32], CatalogGrant>,
    /// The name of each sealed content and what its video leans on.
    pub leaning: BTreeMap<ObjectKey, (FilmName, Vec<ObjectKey>)>,
}

impl Catalog {
    /// An empty catalog.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: CATALOG_VERSION,
            logs: BTreeMap::new(),
        }
    }

    /// Append `op` to `device`'s log, after a [`CatalogOp::Seen`] line when
    /// another log grew since `device` last wrote.
    ///
    /// # Errors
    ///
    /// [`CatalogError::TooLarge`] past `MAX_CATALOG_OPS`.
    pub fn append(&mut self, device: u32, op: CatalogOp) -> Result<(), CatalogError> {
        let grown = self.unseen(device);
        let lines = 1 + usize::from(!grown.is_empty());
        if self.op_count().saturating_add(lines) > MAX_CATALOG_OPS {
            return Err(CatalogError::TooLarge);
        }
        let log = self.logs.entry(device).or_default();
        if !grown.is_empty() {
            log.push(CatalogOp::Seen(grown));
        }
        log.push(op);
        Ok(())
    }

    /// The other logs `device` has not recorded reading to their end, with
    /// their lengths.
    fn unseen(&self, device: u32) -> BTreeMap<u32, u64> {
        let mut seen: BTreeMap<u32, u64> = BTreeMap::new();
        for op in self.logs.get(&device).into_iter().flatten() {
            if let CatalogOp::Seen(lens) = op {
                seen.extend(lens);
            }
        }
        self.logs
            .iter()
            .filter(|(d, _)| **d != device)
            .map(|(d, log)| (*d, log.len() as u64))
            .filter(|(d, len)| *len > seen.get(d).copied().unwrap_or(0))
            .collect()
    }

    /// Every operation, each after all its device had seen when writing it.
    /// Operations neither of which saw the other go by device number.
    fn in_order(&self) -> Vec<&CatalogOp> {
        let mut at: BTreeMap<u32, usize> = self.logs.keys().map(|d| (*d, 0)).collect();
        let mut out = Vec::with_capacity(self.op_count());
        // Whether what `op` says was seen has been replayed. A merge of one
        // device's two diverged logs may leave a length past the log's end.
        let ready = |op: &CatalogOp, at: &BTreeMap<u32, usize>| match op {
            CatalogOp::Seen(lens) => lens.iter().all(|(d, len)| {
                let end = self.logs.get(d).map_or(0, |log| log.len() as u64);
                at.get(d).map_or(0, |n| *n as u64) >= (*len).min(end)
            }),
            _ => true,
        };
        // The first device whose next operation is ready; when two logs wait
        // for each other, which honest writing never makes, the first one
        // with an operation left.
        loop {
            let mut left = self
                .logs
                .iter()
                .filter_map(|(d, log)| Some((*d, log, log.get(*at.get(d)?)?)))
                .peekable();
            let first = left.peek().copied();
            let Some((device, log, op)) = left.find(|(_, _, op)| ready(op, &at)).or(first) else {
                return out;
            };
            // Past this operation, and on to the next one that has to wait.
            let mut n = at.get(&device).copied().unwrap_or(0).saturating_add(1);
            out.push(op);
            while let Some(op) = log.get(n).filter(|op| ready(op, &at)) {
                out.push(op);
                n = n.saturating_add(1);
            }
            at.insert(device, n);
        }
    }

    fn op_count(&self) -> usize {
        self.logs.values().map(Vec::len).sum()
    }

    /// The next object index of `device`: one past the highest it used.
    #[must_use]
    pub fn next_index(&self, device: u32) -> u64 {
        self.logs
            .values()
            .flatten()
            .filter_map(|op| match op {
                CatalogOp::Add(e) | CatalogOp::Move { to: e, .. } if e.device == device => {
                    Some(e.index.saturating_add(1))
                }
                _ => None,
            })
            .max()
            .unwrap_or(0)
    }

    /// Merge `other` into this catalog. A device's log only grows, so the
    /// longer of two logs is kept when one extends the other. Two logs of
    /// one device that diverged (the device wrote from two stale copies)
    /// keep their common prefix, then the operations of both, ordered by
    /// their canonical bytes, without repeats. The result does not depend
    /// on the order of merging.
    pub fn merge(&mut self, other: &Self) {
        for (device, theirs) in &other.logs {
            let ours = self.logs.entry(*device).or_default();
            if theirs.starts_with(ours) {
                ours.clone_from(theirs);
                continue;
            }
            if ours.starts_with(theirs) {
                continue;
            }
            let common = ours
                .iter()
                .zip(theirs.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let mut tail: BTreeSet<Vec<u8>> = BTreeSet::new();
            for op in ours.iter().skip(common).chain(theirs.iter().skip(common)) {
                if let Ok(bytes) = serde_json::to_vec(op) {
                    tail.insert(bytes);
                }
            }
            ours.truncate(common);
            ours.extend(
                tail.iter()
                    .filter_map(|bytes| serde_json::from_slice::<CatalogOp>(bytes).ok()),
            );
        }
    }

    /// Fold every log into what the wallet holds. Devices fold in id order,
    /// each log in its own order.
    #[must_use]
    pub fn view(&self) -> CatalogView {
        let mut view = CatalogView::default();
        for op in self.in_order() {
            match op {
                CatalogOp::Seen(_) => {}
                CatalogOp::Add(e) => {
                    view.entries.insert(e.object, e.clone());
                }
                CatalogOp::Remove { object } => {
                    view.entries.remove(object);
                    view.leaning.remove(object);
                }
                CatalogOp::Move { from, to } => {
                    view.entries.remove(from);
                    view.entries.insert(to.object, to.clone());
                    // The content is the same, so what leaned on the one
                    // leans on the other.
                    if let Some(l) = view.leaning.remove(from) {
                        view.leaning.insert(to.object, l);
                    }
                    for (_, sources) in view.leaning.values_mut() {
                        for source in sources.iter_mut().filter(|s| *s == from) {
                            *source = to.object;
                        }
                    }
                }
                CatalogOp::GrantGiven(g) => {
                    view.given.insert(g.grant_tag, g.clone());
                }
                CatalogOp::GrantReceived(g) => {
                    view.received.insert(g.grant_tag, g.clone());
                }
                CatalogOp::GrantRevoked { grant_tag } => {
                    view.given.remove(grant_tag);
                    view.received.remove(grant_tag);
                }
                CatalogOp::Leans {
                    object,
                    name,
                    sources,
                } => {
                    view.leaning.insert(*object, (*name, sources.clone()));
                }
                // [`crate::circle_book::Files`] folds these.
                CatalogOp::Circle(_) => {}
            }
        }
        view
    }

    /// What `object`, which may have been replaced since, leaned on when it
    /// was written, each source as the wallet holds it now. `None` when the
    /// logs say nothing of it.
    ///
    /// # Errors
    ///
    /// [`CatalogError::SourceGone`] when the wallet let go of one of them.
    pub fn leaned(
        &self,
        object: &ObjectKey,
    ) -> Result<Option<(FilmName, Vec<ObjectKey>)>, CatalogError> {
        let mut said: BTreeMap<ObjectKey, (FilmName, &Vec<ObjectKey>)> = BTreeMap::new();
        for op in self.logs.values().flatten() {
            if let CatalogOp::Leans {
                object,
                name,
                sources,
            } = op
            {
                said.insert(*object, (*name, sources));
            }
        }
        let Some((name, sources)) = said.get(object) else {
            return Ok(None);
        };
        let view = self.view();
        let now = |source: &ObjectKey| {
            if view.entries.contains_key(source) || !said.contains_key(source) {
                return Some(*source);
            }
            let (called, _) = said.get(source)?;
            view.leaning
                .iter()
                .find(|(k, (name, _))| name == called && view.entries.contains_key(*k))
                .map(|(k, _)| *k)
        };
        sources
            .iter()
            .map(now)
            .collect::<Option<Vec<_>>>()
            .map(|sources| Some((*name, sources)))
            .ok_or(CatalogError::SourceGone)
    }

    /// The canonical bytes of the catalog.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Malformed`] if the catalog does not serialize.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        serde_json::to_vec(self).map_err(|_| CatalogError::Malformed)
    }

    /// Parse [`Self::encode`]'s bytes.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Malformed`] for bytes of another shape or version,
    /// [`CatalogError::TooLarge`] past `MAX_CATALOG_OPS`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let catalog: Self = serde_json::from_slice(bytes).map_err(|_| CatalogError::Malformed)?;
        if catalog.version != CATALOG_VERSION {
            return Err(CatalogError::Malformed);
        }
        if catalog.op_count() > MAX_CATALOG_OPS {
            return Err(CatalogError::TooLarge);
        }
        Ok(catalog)
    }

    /// Seal this catalog as a BOF-1 object under the catalog key, naming
    /// `prev` (the previous version) in `prev_object`. `salt` must be fresh
    /// random bytes.
    ///
    /// # Errors
    ///
    /// [`CatalogError`] if the catalog does not serialize or seal.
    pub fn seal(
        &self,
        root: &DataRoot,
        salt: [u8; SEAL_SALT_LEN],
        prev: Option<ObjectKey>,
    ) -> Result<Object, CatalogError> {
        let bytes = self.encode()?;
        let mut object =
            seal_object(&bytes, &root.catalog_key(), salt).map_err(CatalogError::Seal)?;
        if let Some(prev) = prev {
            object.header.flags = Flags::from_byte(Flags::SEALED | Flags::LIVE)
                .map_err(|_| CatalogError::Malformed)?;
            object.header.prev_object = Some(prev);
        }
        Ok(object)
    }

    /// Open a sealed catalog object with the wallet's Data Root. Returns the
    /// catalog and the previous version it names.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Seal`] for a wrong root or tampered object,
    /// [`CatalogError::Malformed`] for a plaintext that is not a catalog.
    pub fn open(
        object: &Object,
        root: &DataRoot,
    ) -> Result<(Self, Option<ObjectKey>), CatalogError> {
        let mut meter = Meter::for_object(
            object
                .header
                .payload_len
                .saturating_mul(8)
                .saturating_add(1 << 20),
        );
        let bytes = open_sealed_object(object, &root.catalog_key(), &mut meter)
            .map_err(CatalogError::Seal)?;
        Ok((Self::decode(&bytes)?, object.header.prev_object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];

    fn entry(device: u32, index: u64, b: u8) -> CatalogEntry {
        CatalogEntry {
            device,
            index,
            object: [b; 32],
            name: format!("file-{b}"),
            kind: "application/octet-stream".to_owned(),
            visibility: EntryVisibility::Sealed,
            len: u64::from(b) * 10,
            nft: None,
        }
    }

    /// The first of five 3-of-5 guardian shares of the pinned root, the
    /// coefficients counting up from 1.
    const GUARDIAN_SHARE_VECTOR: &str = "010301220435157b56cea42c59f13b338768987a53538e87ae9446e87dc37b7b3b77e2acb61e176a948c18bde11d661826c262";

    #[test]
    fn guardians_rebuild_the_data_root_and_never_the_seed() {
        let root = DataRoot::from_seed(&SEED);
        let mut n = 7u8;
        let mut fill = |buf: &mut [u8]| {
            for b in buf {
                n = n.wrapping_mul(13).wrapping_add(1);
                *b = n;
            }
        };
        let shares = root.guardian_shares(3, 5, &mut fill).unwrap();
        assert_eq!(DataRoot::recover(&shares[..3]).unwrap(), root);
        assert_eq!(DataRoot::recover(&shares[2..]).unwrap(), root);
        let picked = [shares[0].clone(), shares[4].clone(), shares[2].clone()];
        assert_eq!(DataRoot::recover(&picked).unwrap(), root);
        // Through bytes, as a guardian hands them back.
        let parsed: Vec<GuardianShare> = shares
            .iter()
            .map(|s| GuardianShare::from_bytes(&s.to_bytes()).unwrap())
            .collect();
        assert_eq!(DataRoot::recover(&parsed[1..4]).unwrap(), root);
        // Two of three: refused, not answered with a wrong root.
        assert_eq!(
            DataRoot::recover(&shares[..2]),
            Err(GuardianError::TooFew { have: 2, need: 3 })
        );
        // A tampered share fails the check; shares of another root do not mix.
        let mut bad = shares[1].clone();
        bad.y[0] ^= 1;
        assert_eq!(
            DataRoot::recover(&[shares[0].clone(), bad, shares[2].clone()]),
            Err(GuardianError::WrongShares)
        );
        let other = DataRoot::from_seed(&[8u8; 32])
            .guardian_shares(3, 5, &mut fill)
            .unwrap();
        assert_eq!(
            DataRoot::recover(&[shares[0].clone(), shares[1].clone(), other[2].clone()]),
            Err(GuardianError::Mixed)
        );
        // The recovered root opens data, and nothing in it is the seed: the
        // spending key derives from the seed on another branch.
        let recovered = DataRoot::recover(&shares[..3]).unwrap();
        assert_eq!(recovered.content_key(1, 2), root.content_key(1, 2));
        assert_ne!(recovered.0, SEED);
        assert!(shares.iter().all(|s| s.y != SEED));
        assert_eq!(
            root.guardian_shares(1, 5, &mut fill),
            Err(GuardianError::BadThreshold)
        );
        assert_eq!(
            root.guardian_shares(4, 3, &mut fill),
            Err(GuardianError::BadThreshold)
        );
        assert!(GuardianShare::from_bytes(&[0u8; 10]).is_err());
    }

    /// The derivations are fixed bytes: the wallet core pins the same
    /// vectors, so a key derived on a phone opens what a desktop sealed.
    #[test]
    fn the_key_hierarchy_is_pinned() {
        let root = DataRoot::from_seed(&SEED);
        assert_eq!(
            hex::encode(root.0),
            "022415355b76ee840c79d11b13a748b85a7373aea78eb466c85de35b5b1b5782"
        );
        assert_eq!(
            hex::encode(root.content_key(1, 2).0),
            "48d6685a987d67b8cbaf70cc7bb47338e9ad502bc979091c6c8f0445a91f2c77"
        );
        assert_eq!(
            hex::encode(root.catalog_tag()),
            "e3ed9fbcb480fbc146ad29e85ee564ea42fcd176c8b332fa1c0751575c84062d"
        );
        assert_eq!(
            hex::encode(root.catalog_key().0),
            "3e22241c0731cf4c8517c1d8814860a422ee3c400b9d5bdeff02df720fa7aeca"
        );
        assert_eq!(
            hex::encode(root.receive_seed()),
            "facd166ae198badb870a6893f884d9f23442554be59fbe2beacdce9ebe1b0968"
        );
        assert_eq!(
            hex::encode(root.vault_key(b"pass").0),
            "e867ed6c720204044b79e2fcc95c7959b3174a4d3de266c9a0d100b9e3144ffd"
        );
        assert_eq!(
            hex::encode(root.seal_salt(1, 2, b"hello")),
            "ab77d5a64ffdac711a7be861944a6aa5940f1ae26dfba48f617ea93bd924d590"
        );
        assert_eq!(
            hex::encode(root.nft_meta_commitment(&[5u8; 32], "photo.png")),
            "c20150f15961e245f3209047f4b574d699e6343924d61d1f8231642cde16a542"
        );
        assert_ne!(
            root.seal_salt(1, 2, b"hello"),
            root.seal_salt(1, 2, b"other")
        );
        assert_eq!(
            root.seal_salt_stream(1, 2, 5, &b"hello"[..]).unwrap(),
            root.seal_salt(1, 2, b"hello")
        );
        assert!(root.seal_salt_stream(1, 2, 6, &b"hello"[..]).is_err());
        let tag = crate::grants::compute_grant_tag(&[9u8; 32], &[8u8; 32]);
        let secret = root.revoke_secret(&[9u8; 32], &[8u8; 32]);
        assert_eq!(
            hex::encode(tag),
            "381b732c71eb1f7cf469a9e96f4c87edcf0f614225b042b4a9b09a3a93c51b7d"
        );
        assert_eq!(
            hex::encode(secret),
            "14013da7444847c4ed8d54627642323d263e79b86142707d165dcb87da709bdf"
        );
        assert_eq!(
            hex::encode(crate::grants::revoke_lock(&tag, &secret)),
            "017202e38c75d55eba0d766c424474d520217238482207f76e8db3e7b9d38e88"
        );
        assert!(root.receive_key().is_ok());
        // Guardian shares: pinned bytes under a fixed coefficient stream,
        // the same the wallet core writes.
        let mut n = 0u8;
        let mut fill = |buf: &mut [u8]| {
            for b in buf {
                n = n.wrapping_add(1);
                *b = n;
            }
        };
        let shares = root.guardian_shares(3, 5, &mut fill).unwrap();
        assert_eq!(hex::encode(shares[0].to_bytes()), GUARDIAN_SHARE_VECTOR);
        assert_ne!(root.content_key(1, 2), root.content_key(2, 1));
        assert_ne!(
            DataRoot::from_seed(&[8u8; 32]).catalog_tag(),
            root.catalog_tag()
        );
        assert_eq!(format!("{root:?}"), "DataRoot(..)");
    }

    #[test]
    fn a_catalog_seals_names_its_previous_version_and_opens_with_the_seed_alone() {
        let root = DataRoot::from_seed(&SEED);
        let mut cat = Catalog::new();
        cat.append(1, CatalogOp::Add(entry(1, 0, 3))).unwrap();
        let first = cat.seal(&root, [1u8; 32], None).unwrap();
        assert!(first.header.prev_object.is_none());
        let encoded = first.encode().unwrap();

        cat.append(1, CatalogOp::Add(entry(1, 1, 4))).unwrap();
        let second = cat.seal(&root, [2u8; 32], Some([9u8; 32])).unwrap();
        let second_bytes = second.encode().unwrap();
        assert_eq!(second.header.prev_object, Some([9u8; 32]));

        // Another device holding only the seed opens it.
        let again = DataRoot::from_seed(&SEED);
        let parsed = Object::decode(&second_bytes, &mut Meter::for_object(1 << 20)).unwrap();
        let (opened, prev) = Catalog::open(&parsed, &again).unwrap();
        assert_eq!(opened, cat);
        assert_eq!(prev, Some([9u8; 32]));
        assert_eq!(opened.view().entries.len(), 2);
        assert_eq!(opened.next_index(1), 2);
        assert_eq!(opened.next_index(5), 0);

        let parsed_first = Object::decode(&encoded, &mut Meter::for_object(1 << 20)).unwrap();
        let wrong = DataRoot::from_seed(&[8u8; 32]);
        assert!(matches!(
            Catalog::open(&parsed_first, &wrong),
            Err(CatalogError::Seal(_))
        ));
    }

    #[test]
    fn merging_is_deterministic_and_order_free() {
        let mut base = Catalog::new();
        base.append(1, CatalogOp::Add(entry(1, 0, 1))).unwrap();

        let mut a = base.clone();
        a.append(1, CatalogOp::Add(entry(1, 1, 2))).unwrap();
        a.append(2, CatalogOp::Add(entry(2, 0, 3))).unwrap();
        let mut b = base.clone();
        b.append(1, CatalogOp::Remove { object: [1u8; 32] })
            .unwrap();
        b.append(3, CatalogOp::Add(entry(3, 0, 4))).unwrap();

        let mut ab = a.clone();
        ab.merge(&b);
        let mut ba = b.clone();
        ba.merge(&a);
        assert_eq!(ab, ba);
        assert_eq!(ab.logs.len(), 3);
        // Device 1 diverged: its common prefix is kept and both tails follow.
        assert_eq!(ab.logs[&1].len(), 3);
        assert_eq!(ab.logs[&1][0], base.logs[&1][0]);

        // A log that only extends another replaces it.
        let mut ext = base.clone();
        ext.merge(&a);
        assert_eq!(ext.logs[&1], a.logs[&1]);
        let mut same = a.clone();
        same.merge(&base);
        assert_eq!(same, a);
    }

    #[test]
    fn the_view_follows_moves_removals_and_revocations() {
        let mut cat = Catalog::new();
        cat.append(1, CatalogOp::Add(entry(1, 0, 1))).unwrap();
        cat.append(1, CatalogOp::Add(entry(1, 1, 2))).unwrap();
        let mut moved = entry(1, 2, 5);
        moved.visibility = EntryVisibility::Public;
        cat.append(
            1,
            CatalogOp::Move {
                from: [1u8; 32],
                to: moved.clone(),
            },
        )
        .unwrap();
        cat.append(1, CatalogOp::Remove { object: [2u8; 32] })
            .unwrap();
        let grant = CatalogGrant {
            grant_tag: [6u8; 32],
            object: [5u8; 32],
            note: "to a friend".to_owned(),
            until_epoch: 9,
            origin: Some(GrantOrigin {
                nft: [4u8; 32],
                grant_nonce: [3u8; 32],
            }),
            capsule: None,
        };
        cat.append(1, CatalogOp::GrantGiven(grant.clone())).unwrap();
        let view = cat.view();
        assert_eq!(view.entries.len(), 1);
        assert_eq!(view.entries[&[5u8; 32]], moved);
        assert_eq!(view.given[&[6u8; 32]], grant);
        cat.append(
            1,
            CatalogOp::GrantRevoked {
                grant_tag: [6u8; 32],
            },
        )
        .unwrap();
        assert!(cat.view().given.is_empty());
        assert_eq!(cat.next_index(1), 3);

        let bytes = cat.encode().unwrap();
        assert_eq!(Catalog::decode(&bytes).unwrap(), cat);
        let mut other = cat.clone();
        other.version = 2;
        assert_eq!(
            Catalog::decode(&other.encode().unwrap()),
            Err(CatalogError::Malformed)
        );
    }

    /// Device numbers are random: what one machine writes about another's
    /// object holds whichever of the two numbers is lower.
    #[test]
    fn what_one_device_does_to_an_entry_of_another_holds_whichever_number_is_lower() {
        let grant = CatalogGrant {
            grant_tag: [6u8; 32],
            object: [1u8; 32],
            note: String::new(),
            until_epoch: 9,
            origin: None,
            capsule: None,
        };
        for (a, b) in [(1u32, 2u32), (2, 1)] {
            let mut cat = Catalog::new();
            cat.append(a, CatalogOp::Add(entry(a, 0, 1))).unwrap();
            cat.append(a, CatalogOp::GrantGiven(grant.clone())).unwrap();
            // B records the NFT it minted over A's object, then revokes A's
            // grant and deletes the object.
            let mut minted = entry(a, 0, 1);
            minted.nft = Some(77);
            let object = minted.object;
            cat.append(
                b,
                CatalogOp::Move {
                    from: object,
                    to: minted.clone(),
                },
            )
            .unwrap();
            assert_eq!(cat.view().entries[&object], minted, "{a} then {b}");
            cat.append(
                b,
                CatalogOp::GrantRevoked {
                    grant_tag: grant.grant_tag,
                },
            )
            .unwrap();
            cat.append(b, CatalogOp::Remove { object }).unwrap();
            assert_eq!(cat.view(), CatalogView::default(), "{a} then {b}");
            // One line for the three operations: A wrote nothing between.
            assert_eq!(cat.logs[&b].len(), 4);

            // A, having read that, adds the object again: it is listed.
            cat.append(a, CatalogOp::Add(entry(a, 0, 1))).unwrap();
            assert_eq!(cat.view().entries.len(), 1, "{a} then {b}");
            let bytes = cat.encode().unwrap();
            assert_eq!(Catalog::decode(&bytes).unwrap().view(), cat.view());
        }
    }

    #[test]
    fn every_operation_is_replayed_once_whatever_the_seen_lines_say() {
        // Two logs waiting for each other, a length past a log's end and a
        // log no one wrote: no operation is lost and the replay ends.
        let mut cat = Catalog::new();
        cat.logs.insert(
            1,
            vec![
                CatalogOp::Seen(BTreeMap::from([(2, 2), (9, 5)])),
                CatalogOp::Add(entry(1, 0, 1)),
            ],
        );
        cat.logs.insert(
            2,
            vec![
                CatalogOp::Seen(BTreeMap::from([(1, 2), (2, 40)])),
                CatalogOp::Add(entry(2, 0, 2)),
            ],
        );
        cat.logs.insert(3, vec![CatalogOp::Add(entry(3, 0, 3))]);
        assert_eq!(cat.in_order().len(), cat.op_count());
        assert_eq!(cat.view().entries.len(), 3);
    }
}
