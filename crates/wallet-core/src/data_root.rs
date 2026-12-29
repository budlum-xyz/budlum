//! The B.U.D. data keys under a wallet's Data Root.
//!
//! WIRING: library - the wallet apps derive their data keys here; the node
//! derives the same bytes in its own client.
//!
//! The same bytes the node's client derives (`crates/bud-core/src/wallet_data.rs`): a
//! phone holding the 24 words opens what a desktop sealed, finds the
//! catalog the chain points to under [`DataRoot::catalog_tag`], and revokes a
//! grant it gave with a secret it rederives. The Data Root grants no
//! spending authority: it is a separate branch of the BIP39 entropy, not the
//! signing seed.
//!
//! Every derivation is the length-prefixed SHA-256 of its fields (each
//! field's length as a little-endian `u64`, then its bytes). The vectors in
//! the tests are the ones `the_key_hierarchy_is_pinned` asserts in the node,
//! so a change on either side fails both.
//!
//! A lost seed is guarded by **guardian shares**: the Data Root split
//! `t`-of-`n` ([`DataRoot::guardian_shares`]), the same shares, byte for
//! byte, the node's client writes. `t` guardians rebuild the Data Root
//! ([`DataRoot::recover`]) and every data key under it, never the spending
//! seed.
//!
//! Coding, sealing and viewing large objects run on the client too, one
//! segment in memory (`budlum_core::bud::client::seal_stream`,
//! `prepare_upload_stream`, `open_view_stream`); a native wallet links that
//! client, and every key it takes comes from here.

use sha2::{Digest, Sha256};
use std::io::Read;
use zeroize::{Zeroize, Zeroizing};

/// Domain of the Data Root.
pub const DATA_ROOT_TAG: &[u8] = b"bud/data-root/v1";
/// Domain of an object's content key.
pub const CONTENT_KEY_TAG: &[u8] = b"bud/content-key/v1";
/// Domain of the catalog tag.
pub const CATALOG_TAG_TAG: &[u8] = b"bud/catalog-tag/v1";
/// Domain of the catalog key.
pub const CATALOG_KEY_TAG: &[u8] = b"bud/catalog-key/v1";
/// Domain of the receive seed.
pub const RECEIVE_SEED_TAG: &[u8] = b"bud/receive/v1";
/// Domain of a vault key.
pub const VAULT_KEY_TAG: &[u8] = b"bud/vault-key/v1";
/// Domain of an object's sealing salt.
pub const SEAL_SALT_TAG: &[u8] = b"bud/seal-salt/v1";
/// Domain of a sealed NFT's metadata commitment.
pub const NFT_META_TAG: &[u8] = b"bud/nft-meta/v1";
/// Domain of a grant's revocation secret.
pub const GRANT_REVOKE_SECRET_TAG: &[u8] = b"BDLM_BUD_GRANT_REVOKE_SECRET_V1";
/// Domain of a grant tag.
pub const GRANT_TAG_DOMAIN: &[u8] = b"BDLM_BUD_GRANT_V1";
/// Domain of a grant's revocation lock.
pub const GRANT_REVOKE_DOMAIN: &[u8] = b"BDLM_BUD_GRANT_REVOKE_V2";

/// Domain of a guardian share's root check.
pub const GUARDIAN_CHECK_TAG: &[u8] = b"bud/guardian-check/v1";
/// The guardian share format.
pub const GUARDIAN_SHARE_VERSION: u8 = 1;
/// A guardian share's encoded length: version, threshold, point, value and
/// the root check.
pub const GUARDIAN_SHARE_LEN: usize = 3 + 32 + 16;

/// One guardian's share of a Data Root, as the node encodes it. Zeroed on
/// drop.
#[derive(Clone, PartialEq, Eq, zeroize::ZeroizeOnDrop)]
pub struct GuardianShare {
    /// Shares needed to rebuild the root.
    pub threshold: u8,
    /// The share's evaluation point.
    pub x: u8,
    /// The share's value.
    pub y: [u8; 32],
    /// The first 16 bytes of `H(tag, root)`.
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
    /// [`GuardianError::Malformed`] for another length or version, or a
    /// zero point or threshold.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardianError {
    /// Not `2 <= threshold <= count < 255`, or too little coefficient
    /// entropy.
    BadThreshold,
    /// A share's bytes do not parse.
    Malformed,
    /// The shares are of different roots or thresholds.
    Mixed,
    /// Fewer shares than the threshold.
    TooFew,
    /// The rebuilt root fails its check.
    WrongShares,
}

impl core::fmt::Display for GuardianError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadThreshold => "guardian shares need 2 <= threshold <= count < 255",
            Self::Malformed => "a guardian share does not parse",
            Self::Mixed => "the shares are of different roots",
            Self::TooFew => "fewer shares than the threshold",
            Self::WrongShares => "the shares do not rebuild their root",
        })
    }
}

impl std::error::Error for GuardianError {}

/// Why a Data Root could not be derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataRootError {
    /// The words are not a valid 24-word phrase.
    Mnemonic(String),
    /// The entropy is not 32 bytes.
    EntropyLength(usize),
}

impl core::fmt::Display for DataRootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Mnemonic(e) => write!(f, "mnemonic: {e}"),
            Self::EntropyLength(n) => write!(f, "the Data Root takes 32 bytes of entropy, not {n}"),
        }
    }
}

impl std::error::Error for DataRootError {}

/// The length-prefixed SHA-256 of `fields`.
fn hash_fields(fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finalize().into()
}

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
    /// The Data Root of a wallet's 32-byte BIP39 entropy.
    #[must_use]
    pub fn from_entropy(entropy: &[u8; 32]) -> Self {
        Self(hash_fields(&[DATA_ROOT_TAG, entropy]))
    }

    /// The Data Root of a 24-word phrase.
    ///
    /// # Errors
    ///
    /// [`DataRootError`] for a phrase that does not check out or does not
    /// carry 32 bytes of entropy.
    pub fn from_mnemonic(phrase: &str) -> Result<Self, DataRootError> {
        let entropy = Zeroizing::new(
            crate::mnemonic_to_entropy(phrase)
                .map_err(|e| DataRootError::Mnemonic(e.to_string()))?,
        );
        let entropy: &[u8; 32] = entropy
            .as_slice()
            .try_into()
            .map_err(|_| DataRootError::EntropyLength(entropy.len()))?;
        Ok(Self::from_entropy(entropy))
    }

    /// The content key of object `index` written by `device`.
    #[must_use]
    pub fn content_key(&self, device: u32, index: u64) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hash_fields(&[
            CONTENT_KEY_TAG,
            &self.0,
            &device.to_le_bytes(),
            &index.to_le_bytes(),
        ]))
    }

    /// The tag the chain's catalog pointer is kept under.
    #[must_use]
    pub fn catalog_tag(&self) -> [u8; 32] {
        hash_fields(&[CATALOG_TAG_TAG, &self.0])
    }

    /// The content key every catalog version is sealed under.
    #[must_use]
    pub fn catalog_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hash_fields(&[CATALOG_KEY_TAG, &self.0]))
    }

    /// The seed of the X-Wing pair others seal grants to.
    #[must_use]
    pub fn receive_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hash_fields(&[RECEIVE_SEED_TAG, &self.0]))
    }

    /// The key of a vault opened by `passphrase` on top of the seed.
    #[must_use]
    pub fn vault_key(&self, passphrase: &[u8]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hash_fields(&[VAULT_KEY_TAG, &self.0, passphrase]))
    }

    /// The sealing salt of object `index` written by `device` over
    /// `content`: the same content at the same path seals to the same
    /// object, so an interrupted upload resumes from the file alone.
    #[must_use]
    pub fn seal_salt(&self, device: u32, index: u64, content: &[u8]) -> [u8; 32] {
        hash_fields(&[
            SEAL_SALT_TAG,
            &self.0,
            &device.to_le_bytes(),
            &index.to_le_bytes(),
            content,
        ])
    }

    /// [`Self::seal_salt`] of `len` bytes read from `reader`, without
    /// holding them.
    ///
    /// # Errors
    ///
    /// The reader's error, or [`std::io::ErrorKind::InvalidData`] when it
    /// ends before or after `len` bytes.
    pub fn seal_salt_stream<R: Read>(
        &self,
        device: u32,
        index: u64,
        len: u64,
        mut reader: R,
    ) -> std::io::Result<[u8; 32]> {
        let mut hasher = Sha256::new();
        for field in [
            SEAL_SALT_TAG,
            &self.0[..],
            &device.to_le_bytes()[..],
            &index.to_le_bytes()[..],
        ] {
            hasher.update((field.len() as u64).to_le_bytes());
            hasher.update(field);
        }
        hasher.update(len.to_le_bytes());
        let mut buf = vec![0u8; 1 << 20];
        let mut seen = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            seen = seen.saturating_add(n as u64);
            if seen > len {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            hasher.update(buf.get(..n).unwrap_or_default());
        }
        if seen != len {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(hasher.finalize().into())
    }

    /// The metadata commitment of a sealed NFT minted over `object` under
    /// `name`.
    #[must_use]
    pub fn nft_meta_commitment(&self, object: &[u8; 32], name: &str) -> [u8; 32] {
        hash_fields(&[NFT_META_TAG, &self.0, object, name.as_bytes()])
    }

    fn guardian_check(&self) -> [u8; 16] {
        let digest = hash_fields(&[GUARDIAN_CHECK_TAG, &self.0]);
        let mut check = [0u8; 16];
        check.copy_from_slice(&digest[..16]);
        check
    }

    /// Split the Data Root into `count` guardian shares, any `threshold` of
    /// which rebuild it. `coeff_entropy` holds the polynomial's
    /// `(threshold - 1) * 32` random bytes, the degree-1 coefficient first.
    ///
    /// # Errors
    ///
    /// [`GuardianError::BadThreshold`] unless `2 <= threshold <= count < 255`
    /// and the entropy covers the coefficients.
    pub fn guardian_shares(
        &self,
        threshold: u8,
        count: u8,
        coeff_entropy: &[u8],
    ) -> Result<Vec<GuardianShare>, GuardianError> {
        let check = self.guardian_check();
        let shares =
            crate::consent_screen::shamir_split_32(&self.0, threshold, count, coeff_entropy)
                .map_err(|_| GuardianError::BadThreshold)?;
        Ok(shares
            .into_iter()
            .map(|mut s| {
                let share = GuardianShare {
                    threshold,
                    x: s.index,
                    y: s.value,
                    check,
                };
                s.value.zeroize();
                share
            })
            .collect())
    }

    /// Rebuild a Data Root from its guardian shares.
    ///
    /// # Errors
    ///
    /// [`GuardianError`] for shares of different roots, fewer than the
    /// threshold, or a set that does not rebuild the root its check names.
    pub fn recover(shares: &[GuardianShare]) -> Result<Self, GuardianError> {
        let first = shares.first().ok_or(GuardianError::TooFew)?;
        if shares
            .iter()
            .any(|s| s.check != first.check || s.threshold != first.threshold)
        {
            return Err(GuardianError::Mixed);
        }
        if shares.len() < usize::from(first.threshold) {
            return Err(GuardianError::TooFew);
        }
        let points: Vec<crate::consent_screen::ShamirShare32> = shares
            .iter()
            .map(|s| crate::consent_screen::ShamirShare32 {
                index: s.x,
                value: s.y,
            })
            .collect();
        let root = Self(
            crate::consent_screen::shamir_reconstruct_32(&points, first.threshold)
                .map_err(|_| GuardianError::WrongShares)?,
        );
        if root.guardian_check() != first.check {
            return Err(GuardianError::WrongShares);
        }
        Ok(root)
    }

    /// The secret whose reveal revokes the grant `(nft_id, grant_nonce)`.
    /// The row stores only its lock ([`revoke_lock`]).
    #[must_use]
    pub fn revoke_secret(&self, nft_id: &[u8; 32], grant_nonce: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hash_fields(&[
            GRANT_REVOKE_SECRET_TAG,
            &self.0,
            nft_id,
            grant_nonce,
        ]))
    }
}

/// The tag of the grant `(nft_id, grant_nonce)`: the row's key on chain.
#[must_use]
pub fn grant_tag(nft_id: &[u8; 32], grant_nonce: &[u8; 32]) -> [u8; 32] {
    hash_fields(&[GRANT_TAG_DOMAIN, nft_id, grant_nonce])
}

/// The revocation lock a grant row stores.
#[must_use]
pub fn revoke_lock(grant_tag: &[u8; 32], revoke_secret: &[u8; 32]) -> [u8; 32] {
    hash_fields(&[GRANT_REVOKE_DOMAIN, grant_tag, revoke_secret])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The node's `the_key_hierarchy_is_pinned` seed.
    const SEED: [u8; 32] = [7u8; 32];

    #[test]
    fn the_key_hierarchy_matches_the_node() {
        let root = DataRoot::from_entropy(&SEED);
        assert_eq!(
            hex::encode(root.0),
            "022415355b76ee840c79d11b13a748b85a7373aea78eb466c85de35b5b1b5782"
        );
        assert_eq!(
            hex::encode(*root.content_key(1, 2)),
            "48d6685a987d67b8cbaf70cc7bb47338e9ad502bc979091c6c8f0445a91f2c77"
        );
        assert_eq!(
            hex::encode(root.catalog_tag()),
            "e3ed9fbcb480fbc146ad29e85ee564ea42fcd176c8b332fa1c0751575c84062d"
        );
        assert_eq!(
            hex::encode(*root.catalog_key()),
            "3e22241c0731cf4c8517c1d8814860a422ee3c400b9d5bdeff02df720fa7aeca"
        );
        assert_eq!(
            hex::encode(*root.receive_seed()),
            "facd166ae198badb870a6893f884d9f23442554be59fbe2beacdce9ebe1b0968"
        );
        assert_eq!(
            hex::encode(*root.vault_key(b"pass")),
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
        assert_eq!(
            root.seal_salt_stream(1, 2, 5, &b"hello"[..]).unwrap(),
            root.seal_salt(1, 2, b"hello")
        );
        assert!(root.seal_salt_stream(1, 2, 6, &b"hello"[..]).is_err());
        assert!(root.seal_salt_stream(1, 2, 4, &b"hello"[..]).is_err());
    }

    #[test]
    fn a_grant_revokes_with_the_secret_the_root_rederives() {
        let root = DataRoot::from_entropy(&SEED);
        let tag = grant_tag(&[9u8; 32], &[8u8; 32]);
        let secret = root.revoke_secret(&[9u8; 32], &[8u8; 32]);
        assert_eq!(
            hex::encode(tag),
            "381b732c71eb1f7cf469a9e96f4c87edcf0f614225b042b4a9b09a3a93c51b7d"
        );
        assert_eq!(
            hex::encode(*secret),
            "14013da7444847c4ed8d54627642323d263e79b86142707d165dcb87da709bdf"
        );
        assert_eq!(
            hex::encode(revoke_lock(&tag, &secret)),
            "017202e38c75d55eba0d766c424474d520217238482207f76e8db3e7b9d38e88"
        );
        assert_ne!(*secret, *root.revoke_secret(&[9u8; 32], &[7u8; 32]));
        assert_eq!(format!("{root:?}"), "DataRoot(..)");
    }

    #[test]
    fn guardian_shares_match_the_node_and_rebuild_the_root() {
        let root = DataRoot::from_entropy(&SEED);
        let entropy: Vec<u8> = (1..=64u8).collect();
        let shares = root.guardian_shares(3, 5, &entropy).unwrap();
        // The node's `GUARDIAN_SHARE_VECTOR`: its fill counts up from 1.
        assert_eq!(
            hex::encode(shares[0].to_bytes()),
            "010301220435157b56cea42c59f13b338768987a53538e87ae9446e87dc37b7b3b77e2acb61e176a948c18bde11d661826c262"
        );
        assert_eq!(DataRoot::recover(&shares[2..]).unwrap(), root);
        let parsed: Vec<GuardianShare> = [&shares[4], &shares[0], &shares[3]]
            .iter()
            .map(|s| GuardianShare::from_bytes(&s.to_bytes()).unwrap())
            .collect();
        assert_eq!(DataRoot::recover(&parsed).unwrap(), root);
        assert_eq!(DataRoot::recover(&shares[..2]), Err(GuardianError::TooFew));
        let mut bad = shares[1].clone();
        bad.y[3] ^= 0x40;
        assert_eq!(
            DataRoot::recover(&[shares[0].clone(), bad, shares[2].clone()]),
            Err(GuardianError::WrongShares)
        );
        let other = DataRoot::from_entropy(&[8u8; 32])
            .guardian_shares(3, 5, &entropy)
            .unwrap();
        assert_eq!(
            DataRoot::recover(&[shares[0].clone(), shares[1].clone(), other[2].clone()]),
            Err(GuardianError::Mixed)
        );
        assert_eq!(
            root.guardian_shares(3, 5, &entropy[..40]),
            Err(GuardianError::BadThreshold)
        );
        assert!(GuardianShare::from_bytes(&[1u8; 5]).is_err());
        assert_eq!(
            format!("{:?}", shares[0]),
            "GuardianShare { threshold: 3, x: 1, .. }"
        );
    }

    #[test]
    fn the_words_give_the_root_of_their_entropy() {
        let phrase = crate::entropy_to_mnemonic(&SEED).unwrap();
        assert_eq!(
            DataRoot::from_mnemonic(&phrase).unwrap(),
            DataRoot::from_entropy(&SEED)
        );
        assert!(DataRoot::from_mnemonic("not a phrase").is_err());
    }
}
