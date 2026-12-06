//! The sidecar: the one off-ledger format of locked dual finality.
//!
//! Signature openings, the epoch-end open blob and deep-lock records never
//! enter a block. They travel in one format, the sidecar, whose gossip topic
//! is the witness channel (`ldf/witness`), and the permanent record of the
//! deep locks keeps their sidecars as open B.U.D. objects
//! (`crate::settlement::deep_lock_archive`). The header binds what the
//! ledger needs: `sidecar_hash` is the commitment of an epoch blob and
//! `deep_lock_digest` the digest of a deep-lock record.
//!
//! Layout, all integers little-endian:
//!
//! | bytes | field |
//! |---|---|
//! | 4 | magic `BLSC` |
//! | 1 | version (1) |
//! | 1 | kind: 1 vote opening, 2 epoch blob, 3 deep lock |
//! | 8 | chain id |
//! | 8 | height: the checkpoint the body belongs to |
//! | 4 | body length |
//! | n | body, the canonical bincode of the kind's record |
//!
//! Decoding is bounded and canonical: a body that does not re-encode to the
//! same bytes, trailing bytes, an unknown kind or a height the body
//! contradicts are refused.
//!
//! WIRING: the witness topic and the deep-lock archive read this format in
//! `src/network/node.rs` and `src/chain/blockchain.rs`.

use super::deep_lock::DeepLockRecord;
use super::hash::{len32, shake_tagged};
use super::vote::VoteOpening;
use super::witness::EpochBlob;

/// The magic of a sidecar.
pub const SIDECAR_MAGIC: [u8; 4] = *b"BLSC";
/// The format version.
pub const SIDECAR_VERSION: u8 = 1;
/// Fixed bytes before the body.
const SIDECAR_PREFIX_BYTES: usize = 4 + 1 + 1 + 8 + 8 + 4;
/// The most bytes of one sidecar: it travels as one gossip message, so it
/// stays a little under the message cap.
pub const MAX_SIDECAR_BYTES: usize = crate::network::protocol::MAX_MESSAGE_SIZE - 4096;
/// Domain tag of a vote opening's sidecar binding.
pub const TAG_SIDECAR: &[u8] = b"BDLM_LDF_SIDECAR_V1";

/// What a sidecar carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarBody {
    /// One signing-lane vote opening (F1, F2).
    VoteOpening(VoteOpening),
    /// The epoch-end open blob (F8).
    EpochBlob(EpochBlob),
    /// A deep-lock record (section 7.9).
    DeepLock(Box<DeepLockRecord>),
}

impl SidecarBody {
    const fn kind(&self) -> u8 {
        match self {
            Self::VoteOpening(_) => 1,
            Self::EpochBlob(_) => 2,
            Self::DeepLock(_) => 3,
        }
    }

    fn encode_body(&self) -> Result<Vec<u8>, SidecarError> {
        let encoded = match self {
            Self::VoteOpening(o) => bincode::serialize(o),
            Self::EpochBlob(b) => bincode::serialize(b),
            Self::DeepLock(r) => bincode::serialize(r.as_ref()),
        };
        encoded.map_err(|_| SidecarError::Body)
    }
}

/// One sidecar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sidecar {
    /// The chain.
    pub chain_id: u64,
    /// The checkpoint the body belongs to: the opening's checkpoint, the
    /// epoch-end checkpoint of a blob, or the deep lock's checkpoint.
    pub height: u64,
    /// The body.
    pub body: SidecarBody,
}

/// Why a sidecar was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SidecarError {
    /// Fewer bytes than the fixed prefix or the declared body.
    #[error("the sidecar is truncated")]
    Truncated,
    /// More bytes than [`MAX_SIDECAR_BYTES`].
    #[error("the sidecar exceeds {MAX_SIDECAR_BYTES} bytes")]
    TooLarge,
    /// Wrong magic.
    #[error("the sidecar magic is wrong")]
    Magic,
    /// Unknown version.
    #[error("unknown sidecar version {0}")]
    Version(u8),
    /// Unknown kind.
    #[error("unknown sidecar kind {0}")]
    Kind(u8),
    /// Bytes after the body.
    #[error("bytes after the sidecar body")]
    Trailing,
    /// The body does not decode, or does not re-encode to the same bytes.
    #[error("the sidecar body is not canonical")]
    Body,
    /// The height disagrees with the body.
    #[error("the sidecar height disagrees with its body")]
    Height,
}

impl Sidecar {
    /// A vote opening's sidecar.
    ///
    /// WIRING: built by the signing lane for each vote, which lands with the
    /// node running both lanes (`docs/pq/LDF_DESIGN.md` section 18).
    #[must_use]
    pub const fn opening(chain_id: u64, opening: VoteOpening) -> Self {
        Self {
            chain_id,
            height: opening.checkpoint_height,
            body: SidecarBody::VoteOpening(opening),
        }
    }

    /// The sidecar of the open blob of the epoch ending at `height`.
    ///
    /// WIRING: built by the signing lane at each epoch-end checkpoint, which
    /// lands with the node running both lanes
    /// (`docs/pq/LDF_DESIGN.md` section 18); the intake already reads it.
    #[must_use]
    pub const fn epoch_blob(chain_id: u64, height: u64, blob: EpochBlob) -> Self {
        Self {
            chain_id,
            height,
            body: SidecarBody::EpochBlob(blob),
        }
    }

    /// A deep lock's sidecar.
    #[must_use]
    pub fn deep_lock(chain_id: u64, record: DeepLockRecord) -> Self {
        Self {
            chain_id,
            height: record.certificate.checkpoint_height,
            body: SidecarBody::DeepLock(Box::new(record)),
        }
    }

    /// The canonical bytes.
    ///
    /// # Errors
    ///
    /// [`SidecarError::Body`] when the body does not serialize and
    /// [`SidecarError::TooLarge`] past [`MAX_SIDECAR_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, SidecarError> {
        let body = self.body.encode_body()?;
        let total = SIDECAR_PREFIX_BYTES.saturating_add(body.len());
        if total > MAX_SIDECAR_BYTES {
            return Err(SidecarError::TooLarge);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&SIDECAR_MAGIC);
        out.push(SIDECAR_VERSION);
        out.push(self.body.kind());
        out.extend_from_slice(&self.chain_id.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        let len = u32::try_from(body.len()).map_err(|_| SidecarError::TooLarge)?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode canonical bytes.
    ///
    /// # Errors
    ///
    /// [`SidecarError`] naming the first rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, SidecarError> {
        if bytes.len() > MAX_SIDECAR_BYTES {
            return Err(SidecarError::TooLarge);
        }
        let (prefix, rest) = bytes
            .split_at_checked(SIDECAR_PREFIX_BYTES)
            .ok_or(SidecarError::Truncated)?;
        let (magic, prefix) = prefix.split_at(4);
        if magic != SIDECAR_MAGIC {
            return Err(SidecarError::Magic);
        }
        let (version, prefix) = prefix.split_at(1);
        let version = version.first().copied().ok_or(SidecarError::Truncated)?;
        if version != SIDECAR_VERSION {
            return Err(SidecarError::Version(version));
        }
        let (kind, prefix) = prefix.split_at(1);
        let kind = kind.first().copied().ok_or(SidecarError::Truncated)?;
        let (chain_id, prefix) = prefix.split_at(8);
        let (height, len) = prefix.split_at(8);
        let chain_id =
            u64::from_le_bytes(chain_id.try_into().map_err(|_| SidecarError::Truncated)?);
        let height = u64::from_le_bytes(height.try_into().map_err(|_| SidecarError::Truncated)?);
        let len = u32::from_le_bytes(len.try_into().map_err(|_| SidecarError::Truncated)?);
        let len = usize::try_from(len).map_err(|_| SidecarError::TooLarge)?;
        let (body, trailing) = rest.split_at_checked(len).ok_or(SidecarError::Truncated)?;
        if !trailing.is_empty() {
            return Err(SidecarError::Trailing);
        }
        let body = match kind {
            1 => SidecarBody::VoteOpening(decode_body(body)?),
            2 => SidecarBody::EpochBlob(decode_body(body)?),
            3 => SidecarBody::DeepLock(Box::new(decode_body(body)?)),
            other => return Err(SidecarError::Kind(other)),
        };
        let sidecar = Self {
            chain_id,
            height,
            body,
        };
        sidecar.check_height()?;
        if sidecar.encode()? != bytes {
            return Err(SidecarError::Body);
        }
        Ok(sidecar)
    }

    fn check_height(&self) -> Result<(), SidecarError> {
        let consistent = match &self.body {
            SidecarBody::VoteOpening(o) => o.checkpoint_height == self.height,
            SidecarBody::EpochBlob(b) => b.openings.keys().all(|(h, _)| *h <= self.height),
            SidecarBody::DeepLock(r) => r.certificate.checkpoint_height == self.height,
        };
        if consistent {
            Ok(())
        } else {
            Err(SidecarError::Height)
        }
    }

    /// The digest the ledger binds: an epoch blob's commitment
    /// (`sidecar_hash`), a deep-lock record's digest (`deep_lock_digest`),
    /// or for a vote opening a tagged digest of the opening, which no header
    /// field carries (its vote commitment binds the signature).
    #[must_use]
    pub fn binding(&self) -> [u8; 32] {
        match &self.body {
            SidecarBody::EpochBlob(b) => b.commitment(),
            SidecarBody::DeepLock(r) => r.digest(),
            SidecarBody::VoteOpening(o) => shake_tagged(
                TAG_SIDECAR,
                &[
                    b"vote-opening",
                    &self.chain_id.to_be_bytes(),
                    &o.epoch.to_be_bytes(),
                    &o.checkpoint_height.to_be_bytes(),
                    &o.voter.to_be_bytes(),
                    &[o.phase.byte()],
                    &len32(&o.signature),
                    &o.signature,
                ],
            ),
        }
    }
}

fn decode_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, SidecarError> {
    crate::network::bounded_bincode::decode_bounded_bincode(body, MAX_SIDECAR_BYTES)
        .map_err(|_| SidecarError::Body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldf::vote::VotePhase;
    use std::collections::BTreeMap;

    fn opening(height: u64) -> VoteOpening {
        VoteOpening {
            epoch: 3,
            checkpoint_height: height,
            voter: 2,
            phase: VotePhase::Precommit,
            signature: vec![7; 40],
        }
    }

    #[test]
    fn every_kind_round_trips_and_binds_what_the_ledger_reads() {
        let one = Sidecar::opening(9, opening(30));
        let bytes = one.encode().expect("encode");
        assert_eq!(Sidecar::decode(&bytes).expect("decode"), one);

        let mut openings = BTreeMap::new();
        openings.insert((30, 2), opening(30));
        let blob = EpochBlob { epoch: 3, openings };
        let commitment = blob.commitment();
        let carried = Sidecar::epoch_blob(9, 40, blob);
        let bytes = carried.encode().expect("encode");
        let back = Sidecar::decode(&bytes).expect("decode");
        assert_eq!(back.binding(), commitment);
        assert_ne!(back.binding(), one.binding());
    }

    #[test]
    fn a_malformed_sidecar_is_refused() {
        let bytes = Sidecar::opening(9, opening(30)).encode().expect("encode");
        assert_eq!(Sidecar::decode(&bytes[..10]), Err(SidecarError::Truncated));

        let mut magic = bytes.clone();
        magic[0] ^= 1;
        assert_eq!(Sidecar::decode(&magic), Err(SidecarError::Magic));

        let mut version = bytes.clone();
        version[4] = 2;
        assert_eq!(Sidecar::decode(&version), Err(SidecarError::Version(2)));

        let mut kind = bytes.clone();
        kind[5] = 9;
        assert_eq!(Sidecar::decode(&kind), Err(SidecarError::Kind(9)));

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(Sidecar::decode(&trailing), Err(SidecarError::Trailing));

        let mut height = bytes.clone();
        height[14] ^= 1;
        assert_eq!(Sidecar::decode(&height), Err(SidecarError::Height));

        let mut wrong_kind = bytes;
        wrong_kind[5] = 3;
        assert_eq!(Sidecar::decode(&wrong_kind), Err(SidecarError::Body));
    }

    #[test]
    fn an_epoch_blob_cannot_carry_an_opening_above_its_checkpoint() {
        let mut openings = BTreeMap::new();
        openings.insert((50, 2), opening(50));
        let blob = EpochBlob { epoch: 3, openings };
        let bytes = Sidecar::epoch_blob(9, 40, blob).encode().expect("encode");
        assert_eq!(Sidecar::decode(&bytes), Err(SidecarError::Height));
    }
}
