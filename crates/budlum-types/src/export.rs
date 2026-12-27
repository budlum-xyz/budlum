//! Export proofs: Budlum finality checked by another chain (the pull mode).
//!
//! A target chain verifies the hub itself. Each target asks for the scheme
//! it can check, so the hub serves one proof per profile:
//!
//! | Profile    | Target                       | Lane A                          | Lane B           |
//! |------------|------------------------------|---------------------------------|------------------|
//! | `evm-ldf`  | EVM chains                   | BLS12-381 quorum (EIP-2537)     | LMS over SHA-256 |
//! | `wasm-ldf` | Cosmos chains (CosmWasm)     | BLS12-381 quorum (host pairing) | LMS over SHA-256 |
//!
//! Both profiles verify the same rule: two thirds of lane A weight signed
//! the checkpoint with BLS, and two thirds of the work-lane committee signed
//! its subject with LMS. Lane A's BLS keys are committed in the lane A set
//! root (each member's `export_key`), so the target checks them against the
//! root the certified subject names; the BUDL lane key enters only by its
//! digest. There is no BLS-only mode, no optimistic window, no fixed
//! attesting key, no ML-DSA and no Ed25519 path. A target without a BLS
//! pairing keeps its verifier closed.
//!
//! The committee is followed through the `next_lane_set_root` of the last
//! checkpoint block of an epoch: the proof carries that block's hash
//! preimage and the next sets, the target recomputes the block hash the
//! certified subject names, reads the root from the lock fields and checks
//! the next sets against it. When that checkpoint missed its certificate, a
//! later one the same sets certified leads back to the block through the
//! preimages of the blocks between them.
//!
//! A committee member signs with its LMS key, or with its LMS key of the next
//! era once the slots of the first are over. A chain that disabled the LMS
//! scheme signs lane B with standby keys no target can check: its verifiers
//! refuse, and stay closed.
//!
//! This module is the one reference verifier. The pairing is the only part
//! a target supplies ([`BlsBackend`]): the node pairs with the `bls12_381`
//! crate, a CosmWasm contract with its host's BLS12-381 functions, and the
//! Solidity verifier mirrors the same steps over the EIP-2537 precompiles.

use serde::{Deserialize, Serialize};

use crate::ldf::{
    dec_u128, hash_fields, hex32, hex_bytes, hex_opt32, keyed_root, lane_root, member_leaf,
    total_weight, verify_lane, LaneMemberWire, LaneSignature, LdfSubject, LdfVerifyError, Quorum,
    SignedAt, LANE_B_TAG, LANE_SET_DOMAIN,
};

/// The domain of the precommit message lane A's BLS quorum signs.
pub const PRECOMMIT_DOMAIN: &[u8] = b"BUDLUM_PRECOMMIT_V2";
/// This constant is exposed for the CosmWasm verifier (`contracts/object-layer/cosmwasm`)
/// and for the tests in `src/light_client/export_profile.rs`.
///
/// The BLS ciphersuite the precommit message names, and the hash-to-curve
/// domain separation tag.
pub const BLS_SCHEME: &str = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";
/// The first field of a block hash preimage.
const BLOCK_TAG: &[u8] = b"BDLM_BLOCK_V5";
/// The field that opens a block's lock fields.
const LOCK_TAG: &[u8] = b"BDLM_BLOCK_LOCK_FIELDS_V1";
/// The index of the block's time, as Unix milliseconds in 16 little-endian
/// bytes, in a block hash preimage.
const PREIMAGE_TIMESTAMP: usize = 2;
/// The index of the previous block's hash, as hex text, in a block hash
/// preimage.
const PREIMAGE_PREVIOUS_HASH: usize = 3;
/// This constant is exposed for the tests in `src/light_client/export_profile.rs`, which check it against the node's own in `src/core/block.rs`.
///
/// The index of the lock bytes in a block hash preimage.
pub const PREIMAGE_LOCK_FIELD: usize = 17;
/// This constant is exposed for the tests in `src/light_client/export_profile.rs`, which check it against the node's own in `src/core/block.rs`.
///
/// Where the presence-tagged `next_lane_set_root` sits in the lock bytes.
pub const LOCK_NEXT_LANE_SET_ROOT_AT: usize = 32 + 32 + 8 + 32 + 1 + 33 + 33;
/// This constant is exposed for the CosmWasm verifier (`contracts/object-layer/cosmwasm`), which links this crate.
///
/// The size of a compressed BLS12-381 G2 public key.
pub const BLS_PUBLIC_KEY_LEN: usize = 96;
/// The size of a compressed BLS12-381 G1 signature.
pub const BLS_SIGNATURE_LEN: usize = 48;

/// The export proof profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportProfile {
    /// EVM chains: BLS12-381 through the EIP-2537 precompiles, LMS through
    /// the SHA-256 precompile.
    #[serde(rename = "evm-ldf")]
    EvmLdf,
    /// Cosmos chains: a CosmWasm light client with the host's BLS12-381
    /// pairing; closed where the host offers none.
    #[serde(rename = "wasm-ldf")]
    WasmLdf,
}

impl ExportProfile {
    /// The profile named `name`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "evm-ldf" => Some(Self::EvmLdf),
            "wasm-ldf" => Some(Self::WasmLdf),
            _ => None,
        }
    }

    /// The profile's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmLdf => "evm-ldf",
            Self::WasmLdf => "wasm-ldf",
        }
    }
}

/// A lane A member as a target reads it: the BUDL lane key enters only by
/// its digest, the BLS key in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportLaneAMember {
    /// The account id.
    #[serde(with = "hex32")]
    pub id: [u8; 32],
    /// Its stake.
    #[serde(with = "dec_u128")]
    pub weight: u128,
    /// The digest of its lane A (BUDL) key.
    #[serde(with = "hex32")]
    pub key_digest: [u8; 32],
    /// Its BLS12-381 public key, 96-byte compressed G2 (empty: cannot sign).
    #[serde(with = "hex_bytes")]
    pub export_key: Vec<u8>,
    /// The digest of its registered next-era key.
    #[serde(default, with = "hex_opt32", skip_serializing_if = "Option::is_none")]
    pub next_digest: Option<[u8; 32]>,
    /// The digest of its standby key.
    #[serde(default, with = "hex_opt32", skip_serializing_if = "Option::is_none")]
    pub standby_digest: Option<[u8; 32]>,
}

impl ExportLaneAMember {
    /// The member's leaf in the lane A set.
    #[must_use]
    pub fn leaf(&self) -> [u8; 32] {
        member_leaf(
            &self.id,
            self.weight,
            &self.key_digest,
            &self.export_key,
            self.next_digest.as_ref(),
            self.standby_digest.as_ref(),
        )
    }
}

/// The root of a lane A list given in id order.
///
/// # Errors
///
/// [`ExportError::Order`] when the ids are not strictly increasing.
pub fn lane_a_root(members: &[ExportLaneAMember]) -> Result<[u8; 32], ExportError> {
    if members.windows(2).any(|w| w[0].id >= w[1].id) {
        return Err(ExportError::Order);
    }
    let leaves: Vec<([u8; 32], [u8; 32])> = members.iter().map(|m| (m.id, m.leaf())).collect();
    Ok(keyed_root(LANE_SET_DOMAIN, &leaves))
}

/// Lane A's BLS quorum for one checkpoint: the aggregate of the precommit
/// signatures over [`bls_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlsQuorum {
    /// The epoch the precommits signed.
    pub epoch: u64,
    /// One bit per lane A member in id order, low bit first.
    #[serde(with = "hex_bytes")]
    pub signers: Vec<u8>,
    /// The aggregate signature, 48-byte compressed G1.
    #[serde(with = "hex_bytes")]
    pub aggregate_signature: Vec<u8>,
}

/// A committee rotation: the hash preimage of the epoch's last checkpoint
/// block and the sets its `next_lane_set_root` commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportRotation {
    /// The hash preimages of the blocks from the certified one down to the
    /// one above the block that commits the sets, newest first. Empty when
    /// the certified block commits them itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<Vec<HexBytes>>,
    /// The fields the committing block's hash frames.
    pub header_fields: Vec<HexBytes>,
    /// The next lane A set, in id order.
    pub next_lane_a: Vec<ExportLaneAMember>,
    /// The next work-lane committee.
    pub next_lane_b: Vec<LaneMemberWire>,
    /// The root of the next committee seat table.
    #[serde(with = "hex32")]
    pub seats_root: [u8; 32],
}

/// Bytes serialized as hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HexBytes(#[serde(with = "hex_bytes")] pub Vec<u8>);

/// One export proof (`bud_getLdfExportProof`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdfExportProof {
    /// The profile the proof is for.
    pub profile: ExportProfile,
    /// The certified subject.
    pub subject: LdfSubject,
    /// Lane A as it certified the checkpoint, in id order.
    pub lane_a: Vec<ExportLaneAMember>,
    /// The work-lane committee as it certified the checkpoint.
    pub lane_b: Vec<LaneMemberWire>,
    /// Lane A's BLS quorum.
    pub bls: BlsQuorum,
    /// The committee's LMS signatures over the subject.
    pub lane_b_signatures: Vec<LaneSignature>,
    /// The committee rotation, when the checkpoint commits one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<ExportRotation>,
}

/// This type is exposed for the CosmWasm verifier (`contracts/object-layer/cosmwasm`), which links this crate.
///
/// What a target trusts: the chain, the policy and the two set roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportTrust {
    /// The Budlum chain id.
    pub chain_id: u64,
    /// The finality policy.
    pub policy_id: u32,
    /// Lane A's set root.
    #[serde(with = "hex32")]
    pub lane_a_root: [u8; 32],
    /// The committee's set root.
    #[serde(with = "hex32")]
    pub lane_b_root: [u8; 32],
}

/// This type is exposed for callers of `verify_export_proof`, which returns it.
///
/// A checkpoint a target accepted, and the trust after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedExport {
    /// The checkpoint height.
    pub height: u64,
    /// Its block hash.
    pub block_hash: [u8; 32],
    /// The state root after it.
    pub state_root: [u8; 32],
    /// The trust for the next proof (moved by a rotation).
    pub trust: ExportTrust,
    /// The time of the block that committed the sets of a rotation, in Unix
    /// milliseconds. A target trusts a set for a time shorter than the
    /// unbonding period, counted from here: members that took their bonds out
    /// lose nothing by signing a second history.
    pub sets_committed_ms: Option<u128>,
}

/// This type is exposed for the CosmWasm verifier (`contracts/object-layer/cosmwasm`), which links this crate.
///
/// Why a target refuses an export proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// Another chain or policy.
    WrongChain,
    /// The subject names sets the target does not trust.
    SetsNotTrusted,
    /// A member list does not hash to its root.
    SetRootMismatch,
    /// A lane A list out of id order.
    Order,
    /// A malformed signer bitmap.
    Bitmap,
    /// A signer without a BLS key, or a key that does not decode.
    BadBlsKey,
    /// The BLS aggregate does not verify.
    BadBlsSignature,
    /// The target offers no BLS12-381 pairing: its verifier is closed.
    NoPairing,
    /// A lane holds less than two thirds.
    NoQuorum(&'static str),
    /// A lane B signature does not verify.
    LaneB(LdfVerifyError),
    /// The rotation preimage does not hash to the block, or carries no root.
    Rotation(&'static str),
}

impl core::fmt::Display for ExportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongChain => f.write_str("another chain or finality policy"),
            Self::SetsNotTrusted => f.write_str("the subject names sets the target does not trust"),
            Self::SetRootMismatch => f.write_str("a member list does not hash to its root"),
            Self::Order => f.write_str("a lane A list out of id order"),
            Self::Bitmap => f.write_str("a malformed signer bitmap"),
            Self::BadBlsKey => f.write_str("a signer without a valid BLS key"),
            Self::BadBlsSignature => f.write_str("the BLS aggregate does not verify"),
            Self::NoPairing => f.write_str("the target offers no BLS12-381 pairing"),
            Self::NoQuorum(lane) => write!(f, "{lane} holds less than two thirds"),
            Self::LaneB(e) => write!(f, "lane B: {e}"),
            Self::Rotation(why) => write!(f, "rotation: {why}"),
        }
    }
}

/// This trait is exposed for the CosmWasm verifier (`contracts/object-layer/cosmwasm`), which links this crate.
///
/// The BLS12-381 operations a target supplies.
pub trait BlsBackend {
    /// Whether `signature` (48-byte compressed G1) is a BLS signature of
    /// `message` under the aggregate of `keys` (96-byte compressed G2 each),
    /// in the [`BLS_SCHEME`] ciphersuite.
    ///
    /// # Errors
    ///
    /// [`ExportError::BadBlsKey`] for a key that does not decode to a
    /// subgroup point, [`ExportError::BadBlsSignature`] when the pairing
    /// fails, [`ExportError::NoPairing`] when the target has none.
    fn verify_aggregate(
        &self,
        keys: &[[u8; BLS_PUBLIC_KEY_LEN]],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ExportError>;
}

/// This function is exposed for the tests in `src/light_client/export_profile.rs`, through its re-export.
///
/// The bytes lane A's BLS quorum signs: the precommit message of the
/// checkpoint the subject names (the node's `checkpoint_signing_message`).
#[must_use]
pub fn bls_message(subject: &LdfSubject, epoch: u64) -> Vec<u8> {
    let hash = hex::encode(subject.block_hash);
    let mut msg = Vec::with_capacity(PRECOMMIT_DOMAIN.len() + BLS_SCHEME.len() + 24 + hash.len());
    msg.extend_from_slice(PRECOMMIT_DOMAIN);
    msg.extend_from_slice(BLS_SCHEME.as_bytes());
    msg.extend_from_slice(&subject.chain_id.to_le_bytes());
    msg.extend_from_slice(&epoch.to_le_bytes());
    msg.extend_from_slice(&subject.height.to_le_bytes());
    msg.extend_from_slice(hash.as_bytes());
    msg
}

/// The `next_lane_set_root` a header commits for these sets (the node's
/// `set_commitments`).
#[must_use]
pub fn next_lane_set_root(
    lane_a_root: &[u8; 32],
    lane_b_root: &[u8; 32],
    seats_root: &[u8; 32],
) -> [u8; 32] {
    hash_fields(&[
        b"BDLM_NEXT_LANE_SET_V1",
        lane_a_root,
        lane_b_root,
        seats_root,
    ])
}

/// The fields of a block hash preimage that hashes to `block_hash`.
fn block_preimage<'a>(
    fields: &'a [HexBytes],
    block_hash: &[u8; 32],
) -> Result<Vec<&'a [u8]>, ExportError> {
    let refs: Vec<&[u8]> = fields.iter().map(|f| f.0.as_slice()).collect();
    if refs.first().copied() != Some(BLOCK_TAG) {
        return Err(ExportError::Rotation("not a block hash preimage"));
    }
    if hash_fields(&refs) != *block_hash {
        return Err(ExportError::Rotation(
            "the preimage does not hash to the block",
        ));
    }
    Ok(refs)
}

/// The lock bytes of a block hash preimage, long enough to hold the
/// presence-tagged `next_lane_set_root`.
fn lock_field<'a>(refs: &[&'a [u8]]) -> Result<&'a [u8], ExportError> {
    let lock = refs
        .get(PREIMAGE_LOCK_FIELD)
        .copied()
        .ok_or(ExportError::Rotation("no lock fields"))?;
    if lock.len() < LOCK_NEXT_LANE_SET_ROOT_AT + 33
        || refs.get(PREIMAGE_LOCK_FIELD - 1).copied() != Some(LOCK_TAG)
    {
        return Err(ExportError::Rotation("no lock fields"));
    }
    Ok(lock)
}

/// The hash of the block before the one whose hash preimage `fields` is. A
/// block that commits next lane sets is refused here: the walk back from a
/// certified block ends at the newest commitment. One that went on could end
/// at an older epoch's, and hand a client back to sets that have left, whose
/// members have nothing at stake any more.
fn previous_block_hash(
    fields: &[HexBytes],
    block_hash: &[u8; 32],
) -> Result<[u8; 32], ExportError> {
    let refs = block_preimage(fields, block_hash)?;
    if lock_field(&refs)?[LOCK_NEXT_LANE_SET_ROOT_AT] != 0 {
        return Err(ExportError::Rotation(
            "a header above the commitment commits newer lane sets",
        ));
    }
    let mut previous = [0u8; 32];
    refs.get(PREIMAGE_PREVIOUS_HASH)
        .and_then(|text| hex::decode_to_slice(text, &mut previous).ok())
        .ok_or(ExportError::Rotation("the preimage names no block before"))?;
    Ok(previous)
}

/// This function is exposed for the tests in `src/light_client/export_profile.rs`, through its re-export.
///
/// Read the `next_lane_set_root` from a block hash preimage that hashes to
/// `block_hash`.
///
/// # Errors
///
/// [`ExportError::Rotation`] when the fields do not hash to the block, the
/// lock field is short, or it carries no root.
pub fn rotation_root(fields: &[HexBytes], block_hash: &[u8; 32]) -> Result<[u8; 32], ExportError> {
    let refs = block_preimage(fields, block_hash)?;
    let lock = lock_field(&refs)?;
    let at = LOCK_NEXT_LANE_SET_ROOT_AT;
    if lock[at] != 1 {
        return Err(ExportError::Rotation("the block commits no next lane sets"));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&lock[at + 1..at + 33]);
    Ok(root)
}

/// The `next_lane_set_root` a certified block leads to: `links` are the
/// preimages from that block down to the one above the block that commits the
/// root, newest first, and `fields` is the committing block's own.
///
/// # Errors
///
/// [`ExportError::Rotation`] for a preimage that does not hash to the block it
/// stands for, a link that commits a root of its own, or a last block that
/// commits none.
pub(crate) fn linked_rotation_root(
    links: &[Vec<HexBytes>],
    fields: &[HexBytes],
    certified: &[u8; 32],
) -> Result<[u8; 32], ExportError> {
    let committing = links
        .iter()
        .try_fold(*certified, |hash, link| previous_block_hash(link, &hash))?;
    rotation_root(fields, &committing)
}

/// This function is exposed for the tests in `src/light_client/export_profile.rs`, through its re-export.
///
/// The signer indices a bitmap over `n` members names.
///
/// # Errors
///
/// [`ExportError::Bitmap`] for the wrong length or a bit past the list.
pub fn bls_signers(n: usize, bitmap: &[u8]) -> Result<Vec<usize>, ExportError> {
    if bitmap.len() != n.div_ceil(8) {
        return Err(ExportError::Bitmap);
    }
    if !n.is_multiple_of(8) {
        if let Some(last) = bitmap.last() {
            if last >> (n % 8) != 0 {
                return Err(ExportError::Bitmap);
            }
        }
    }
    Ok((0..n)
        .filter(|i| bitmap[i / 8] & (1 << (i % 8)) != 0)
        .collect())
}

/// Verify lane A's BLS quorum against its member list.
///
/// # Errors
///
/// The first refusal: bitmap, key, quorum or pairing.
fn verify_bls_quorum(
    lane_a: &[ExportLaneAMember],
    subject: &LdfSubject,
    bls: &BlsQuorum,
    backend: &dyn BlsBackend,
) -> Result<(), ExportError> {
    let signers = bls_signers(lane_a.len(), &bls.signers)?;
    let total = total_weight(lane_a.iter().map(|m| m.weight));
    let mut signed = 0u128;
    let mut keys = Vec::with_capacity(signers.len());
    for i in &signers {
        let member = &lane_a[*i];
        let key: [u8; BLS_PUBLIC_KEY_LEN] = member
            .export_key
            .as_slice()
            .try_into()
            .map_err(|_| ExportError::BadBlsKey)?;
        keys.push(key);
        signed = signed.saturating_add(member.weight);
    }
    if !Quorum::TwoThirds.reached(signed, total) {
        return Err(ExportError::NoQuorum("lane A"));
    }
    if bls.aggregate_signature.len() != BLS_SIGNATURE_LEN {
        return Err(ExportError::BadBlsSignature);
    }
    backend.verify_aggregate(
        &keys,
        &bls_message(subject, bls.epoch),
        &bls.aggregate_signature,
    )
}

/// This function is exposed for the CosmWasm verifier (`contracts/object-layer/cosmwasm`) and for the node's `light_client::export_profile`, which both run this one reference verifier.
///
/// Verify an export proof the way a target does, and return the checkpoint
/// and the trust after it.
///
/// # Errors
///
/// [`ExportError`] naming the first check that fails.
pub fn verify_export_proof(
    trust: &ExportTrust,
    proof: &LdfExportProof,
    backend: &dyn BlsBackend,
) -> Result<VerifiedExport, ExportError> {
    let s = &proof.subject;
    if s.chain_id != trust.chain_id || s.policy_id != trust.policy_id {
        return Err(ExportError::WrongChain);
    }
    if s.lane_a_root != trust.lane_a_root || s.lane_b_root != trust.lane_b_root {
        return Err(ExportError::SetsNotTrusted);
    }
    if lane_a_root(&proof.lane_a)? != trust.lane_a_root
        || lane_root(&proof.lane_b).map_err(ExportError::LaneB)? != trust.lane_b_root
    {
        return Err(ExportError::SetRootMismatch);
    }
    verify_bls_quorum(&proof.lane_a, s, &proof.bls, backend)?;
    verify_lane(
        LANE_B_TAG,
        &proof.lane_b,
        SignedAt::Slot(s.height),
        &s.message(LANE_B_TAG),
        &proof.lane_b_signatures,
        Quorum::TwoThirds,
        &[],
    )
    .map_err(|e| match e {
        LdfVerifyError::NoQuorum => ExportError::NoQuorum("lane B"),
        other => ExportError::LaneB(other),
    })?;
    let mut next = *trust;
    let mut sets_committed_ms = None;
    if let Some(r) = &proof.rotation {
        let root = linked_rotation_root(&r.links, &r.header_fields, &s.block_hash)?;
        let a = lane_a_root(&r.next_lane_a)?;
        let b = lane_root(&r.next_lane_b).map_err(ExportError::LaneB)?;
        if next_lane_set_root(&a, &b, &r.seats_root) != root {
            return Err(ExportError::Rotation(
                "the next sets are not the committed ones",
            ));
        }
        next.lane_a_root = a;
        next.lane_b_root = b;
        // The walk above checked that these fields hash to the block.
        let time = r.header_fields.get(PREIMAGE_TIMESTAMP);
        let time: [u8; 16] = time
            .and_then(|field| field.0.as_slice().try_into().ok())
            .ok_or(ExportError::Rotation("the preimage names no time"))?;
        sets_committed_ms = Some(u128::from_le_bytes(time));
    }
    Ok(VerifiedExport {
        height: s.height,
        block_hash: s.block_hash,
        state_root: s.state_root,
        trust: next,
        sets_committed_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Never;

    impl BlsBackend for Never {
        fn verify_aggregate(
            &self,
            _keys: &[[u8; BLS_PUBLIC_KEY_LEN]],
            _message: &[u8],
            _signature: &[u8],
        ) -> Result<(), ExportError> {
            Err(ExportError::NoPairing)
        }
    }

    fn member(id: u8, weight: u128) -> ExportLaneAMember {
        ExportLaneAMember {
            id: [id; 32],
            weight,
            key_digest: [id ^ 0x55; 32],
            export_key: vec![id; BLS_PUBLIC_KEY_LEN],
            next_digest: None,
            standby_digest: None,
        }
    }

    #[test]
    fn a_bitmap_is_exactly_one_bit_per_member() {
        assert_eq!(bls_signers(4, &[0b0000_0111]), Ok(vec![0, 1, 2]));
        assert_eq!(bls_signers(4, &[0b0001_0111]), Err(ExportError::Bitmap));
        assert_eq!(bls_signers(4, &[0b0111, 0]), Err(ExportError::Bitmap));
        assert_eq!(bls_signers(9, &[0xFF, 0x01]).map(|v| v.len()), Ok(9));
    }

    #[test]
    fn a_lane_a_list_out_of_id_order_has_no_root() {
        assert!(lane_a_root(&[member(1, 1), member(2, 1)]).is_ok());
        assert_eq!(
            lane_a_root(&[member(2, 1), member(1, 1)]),
            Err(ExportError::Order)
        );
    }

    #[test]
    fn a_target_without_a_pairing_refuses_instead_of_trusting_one_lane() {
        let lane_a = vec![member(1, 1), member(2, 1), member(3, 1)];
        let subject = LdfSubject {
            chain_id: 1,
            height: 5,
            block_hash: [7; 32],
            lock_hash: [8; 32],
            state_root: [9; 32],
            prev_certificate: [0; 32],
            lane_a_root: [1; 32],
            lane_b_root: [2; 32],
            policy_id: 1,
        };
        let quorum = BlsQuorum {
            epoch: 0,
            signers: vec![0b0111],
            aggregate_signature: vec![0; BLS_SIGNATURE_LEN],
        };
        assert_eq!(
            verify_bls_quorum(&lane_a, &subject, &quorum, &Never),
            Err(ExportError::NoPairing)
        );
        let weak = BlsQuorum {
            signers: vec![0b0001],
            ..quorum
        };
        assert_eq!(
            verify_bls_quorum(&lane_a, &subject, &weak, &Never),
            Err(ExportError::NoQuorum("lane A"))
        );
    }

    #[test]
    fn the_bls_message_is_the_precommit_message() {
        let subject = LdfSubject {
            chain_id: 45262,
            height: 25,
            block_hash: [0xAB; 32],
            lock_hash: [0; 32],
            state_root: [0; 32],
            prev_certificate: [0; 32],
            lane_a_root: [0; 32],
            lane_b_root: [0; 32],
            policy_id: 1,
        };
        let msg = bls_message(&subject, 3);
        assert!(msg.starts_with(b"BUDLUM_PRECOMMIT_V2BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"));
        assert!(msg.ends_with(hex::encode([0xAB; 32]).as_bytes()));
        assert_eq!(msg.len(), 19 + 43 + 24 + 64);
    }
}
