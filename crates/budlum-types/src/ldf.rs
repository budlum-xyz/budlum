//! LDF checkpoint verification for clients that do not link the node.
//!
//! A phone, a wallet or a light node follows the chain with the hub's own
//! finality rule: a checkpoint is final when two thirds of lane A's weight
//! (BUDL over SHAKE-256) **and** two thirds of the work-lane committee's
//! seats (LMS over SHA-256) signed the same checkpoint subject. There is no
//! BLS-only and no lattice path: a client trusts exactly what a full node
//! trusts.
//!
//! The client holds an [`LdfTrust`]: the lane set roots it follows, the
//! committee of the last deep lock it verified, and that deep lock's digest.
//!
//! * [`verify_ldf_checkpoint`] verifies one checkpoint certified by the
//!   trusted sets (an intermediate checkpoint, on demand).
//! * [`follow_checkpoint`] verifies one checkpoint and moves the trust with
//!   it: the last checkpoint block of an epoch commits the next epoch's lane
//!   sets in its hash, so a certificate over that hash, or over a later block
//!   whose headers lead back to it, is the hand-over. A client that follows
//!   the first certified checkpoint after every such block never loses the
//!   sets.
//! * [`follow_deep_lock`] moves the anchor to the next hourly deep lock: the
//!   deep lock's certificate verifies against the sets its subject names,
//!   and its bridge carries signatures of more than one third of the
//!   committee of the anchor. It is how a client that missed the epochs in
//!   between catches up.
//!
//! The trusted sets change in these two ways only: a checkpoint certified by
//! sets the client reached through neither is refused. [`crate::follow`] walks
//! both ways from a node's answers.
//!
//! Every digest here is byte-identical to the node's (`src/consensus/ldf`);
//! the node's tests verify node-built certificates and deep locks with this
//! module.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::export::{linked_rotation_root, next_lane_set_root, HexBytes};

/// The keyed tree domain of a lane set root.
pub const LANE_SET_DOMAIN: &[u8] = b"BDLM_LANE_SET_V1";
/// The keyed tree domain of a certificate's signer root.
const SIGNERS_DOMAIN: &[u8] = b"BDLM_LDF_SIGNERS_V1";
/// Lane A's tag in every signed message.
const LANE_A_TAG: u8 = 0xA0;
/// Lane B's tag in every signed message.
pub const LANE_B_TAG: u8 = 0xB0;
/// The largest encoded lane key.
const MAX_LANE_KEY_BYTES: usize = 128;

/// SHA-256 over length-framed fields: each field is preceded by its length
/// as a little-endian `u64`. The node's `hash_fields_bytes`.
#[must_use]
pub fn hash_fields(fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finalize().into()
}

/// Serde: a 32-byte value as lowercase hex.
pub mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let text = text.strip_prefix("0x").unwrap_or(&text);
        let bytes = hex::decode(text).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

/// Serde: an optional 32-byte value as hex or null.
pub mod hex_opt32 {
    use serde::{Deserialize, Deserializer, Serializer};

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => s.serialize_some(&hex::encode(v)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        let Some(text) = Option::<String>::deserialize(d)? else {
            return Ok(None);
        };
        let text = text.strip_prefix("0x").unwrap_or(&text);
        let bytes = hex::decode(text).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map(Some)
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

/// Serde: bytes as lowercase hex.
pub mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        let text = text.strip_prefix("0x").unwrap_or(&text);
        hex::decode(text).map_err(serde::de::Error::custom)
    }
}

/// Serde: a `u128` as a decimal string.
pub mod dec_u128 {
    use serde::{Deserialize, Deserializer, Serializer};

    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// What both lanes sign for one checkpoint (the node's `CheckpointSubject`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdfSubject {
    /// The chain id.
    pub chain_id: u64,
    /// The checkpoint height.
    pub height: u64,
    /// The checkpoint block hash.
    #[serde(with = "hex32")]
    pub block_hash: [u8; 32],
    /// The checkpoint block's lock hash.
    #[serde(with = "hex32")]
    pub lock_hash: [u8; 32],
    /// The state root after the checkpoint block.
    #[serde(with = "hex32")]
    pub state_root: [u8; 32],
    /// The digest of the last certificate the chain held at the end of the
    /// checkpoint block (zero before the first).
    #[serde(with = "hex32")]
    pub prev_certificate: [u8; 32],
    /// Lane A's set root.
    #[serde(with = "hex32")]
    pub lane_a_root: [u8; 32],
    /// The work-lane committee's set root.
    #[serde(with = "hex32")]
    pub lane_b_root: [u8; 32],
    /// The finality policy.
    pub policy_id: u32,
}

impl LdfSubject {
    /// The subject digest.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields(&[
            b"BDLM_LDF_SUBJECT_V2",
            &self.chain_id.to_le_bytes(),
            &self.height.to_le_bytes(),
            &self.block_hash,
            &self.lock_hash,
            &self.state_root,
            &self.prev_certificate,
            &self.lane_a_root,
            &self.lane_b_root,
            &self.policy_id.to_le_bytes(),
        ])
    }

    /// The bytes a member of the lane tagged `lane_tag` signs.
    #[must_use]
    pub fn message(&self, lane_tag: u8) -> Vec<u8> {
        let mut m = b"BDLM_LDF_ATTEST_V1".to_vec();
        m.push(lane_tag);
        m.extend_from_slice(&self.digest());
        m
    }
}

/// One lane member: its account id, weight and canonical lane key bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneMemberWire {
    /// The account id.
    #[serde(with = "hex32")]
    pub id: [u8; 32],
    /// Stake on lane A, bond on lane B.
    #[serde(with = "dec_u128")]
    pub weight: u128,
    /// The lane key, in the encoding the state carries.
    #[serde(with = "hex_bytes")]
    pub key: Vec<u8>,
    /// A lane A member's BLS12-381 public key (96-byte compressed G2), the
    /// key the export profiles verify by; empty when absent. The leaf
    /// commits it only when present.
    #[serde(default, with = "hex_bytes", skip_serializing_if = "Vec::is_empty")]
    pub export_key: Vec<u8>,
    /// The member's key of the next era, once it registered one: it signs
    /// from the slot the era of `key` ends at. The leaf commits it when
    /// present.
    #[serde(default, with = "hex_bytes", skip_serializing_if = "Vec::is_empty")]
    pub next: Vec<u8>,
    /// The member's standby key, from the other hash family: it signs once
    /// the chain disabled the scheme of `key`. The leaf commits it when
    /// present.
    #[serde(default, with = "hex_bytes", skip_serializing_if = "Vec::is_empty")]
    pub standby: Vec<u8>,
}

/// Decode a lane key.
fn decode_key(bytes: &[u8]) -> Result<LaneKeyWire, LdfVerifyError> {
    LaneKeyWire::decode(bytes).ok_or(LdfVerifyError::BadKey)
}

impl LaneMemberWire {
    /// The member's leaf in its lane set.
    ///
    /// # Errors
    ///
    /// [`LdfVerifyError::BadKey`] when a key does not decode.
    pub fn leaf(&self) -> Result<[u8; 32], LdfVerifyError> {
        let optional = |bytes: &[u8]| {
            (!bytes.is_empty())
                .then(|| decode_key(bytes).map(|key| key.digest()))
                .transpose()
        };
        Ok(member_leaf(
            &self.id,
            self.weight,
            &decode_key(&self.key)?.digest(),
            &self.export_key,
            optional(&self.next)?.as_ref(),
            optional(&self.standby)?.as_ref(),
        ))
    }

    /// The member's keys, in the order it signs with them.
    fn keys(&self) -> Result<Vec<LaneKeyWire>, LdfVerifyError> {
        std::iter::once(&self.key)
            .chain(
                [&self.next, &self.standby]
                    .into_iter()
                    .filter(|k| !k.is_empty()),
            )
            .map(|bytes| decode_key(bytes))
            .collect()
    }
}

/// The identifier of a lane key's scheme in the chain's scheme table; `None`
/// for bytes that are no lane key.
///
/// exposed for: the test in `src/light_client/ldf_proof.rs` that holds it
/// against the node's table.
#[must_use]
pub fn lane_key_scheme(key: &[u8]) -> Option<u16> {
    LaneKeyWire::decode(key).map(|key| key.scheme_id())
}

/// The key a member with `keys` signs with at `height`, as the node picks it
/// (`LaneMember::live_key`): the first whose scheme signs and whose era holds
/// the slot of `height`.
fn live_key<'a>(
    keys: &'a [LaneKeyWire],
    height: u64,
    disabled_schemes: &[u16],
) -> Option<&'a LaneKeyWire> {
    keys.iter()
        .find(|key| !disabled_schemes.contains(&key.scheme_id()) && key.covers(height))
}

/// A lane member's leaf: `H("BDLM_LANE_MEMBER_V1", id, weight, key digest
/// [, export key] [, "next", next key digest] [, "standby", standby digest])`,
/// each optional part only when present.
#[must_use]
pub fn member_leaf(
    id: &[u8; 32],
    weight: u128,
    key_digest: &[u8; 32],
    export_key: &[u8],
    next: Option<&[u8; 32]>,
    standby: Option<&[u8; 32]>,
) -> [u8; 32] {
    let weight = weight.to_le_bytes();
    let mut fields: Vec<&[u8]> = vec![b"BDLM_LANE_MEMBER_V1", id, &weight, key_digest];
    if !export_key.is_empty() {
        fields.push(export_key);
    }
    if let Some(next) = next {
        fields.push(b"next");
        fields.push(next);
    }
    if let Some(standby) = standby {
        fields.push(b"standby");
        fields.push(standby);
    }
    hash_fields(&fields)
}

/// One member's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneSignature {
    /// The signer's account id.
    #[serde(with = "hex32")]
    pub member: [u8; 32],
    /// The lane signature.
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}

/// An LDF certificate with its signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdfCertificateWire {
    /// What was signed.
    pub subject: LdfSubject,
    /// Lane A signatures.
    pub lane_a: Vec<LaneSignature>,
    /// Lane B (committee) signatures.
    pub lane_b: Vec<LaneSignature>,
}

/// The deep lock part of a proof: the link to the previous deep lock and the
/// bridge signed by its committee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepLockWire {
    /// The previous deep lock's digest (`None` for the first).
    #[serde(with = "hex_opt32")]
    pub previous: Option<[u8; 32]>,
    /// The bridge signatures.
    pub bridge: Vec<LaneSignature>,
}

/// A checkpoint proof as the node serves it (`bud_getLdfCheckpointProof`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdfCheckpointProof {
    /// The certificate.
    pub certificate: LdfCertificateWire,
    /// Lane A's members, whose root the subject names.
    pub lane_a_set: Vec<LaneMemberWire>,
    /// The committee's members, whose root the subject names.
    pub lane_b_set: Vec<LaneMemberWire>,
    /// Present when the checkpoint is a deep lock.
    #[serde(default)]
    pub deep_lock: Option<DeepLockWire>,
    /// The next lane sets, when this chain committed ones at or below the
    /// checkpoint that the checkpoint was not yet certified by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<LdfRotationWire>,
    /// The lane schemes the answering node holds disabled. No lane signs this:
    /// it serves the reader that takes the lane sets on that node's word too,
    /// as a domain producer does. A client goes by its trust
    /// ([`LdfTrust::disabled_schemes`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_schemes: Vec<u16>,
}

/// The lane sets the last checkpoint block of an epoch commits, opened from
/// its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdfRotationWire {
    /// The hash preimages of the blocks from the certified one down to the
    /// one above the block that commits the sets, newest first. Empty when
    /// the certified block commits them itself. That block's own checkpoint
    /// can have missed its certificate, and the first one certified after it
    /// is then the hand-over.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<Vec<HexBytes>>,
    /// The hash preimage of the block that commits the sets.
    pub header_fields: Vec<HexBytes>,
    /// The next lane A set root.
    #[serde(with = "hex32")]
    pub next_lane_a_root: [u8; 32],
    /// The next committee set root.
    #[serde(with = "hex32")]
    pub next_lane_b_root: [u8; 32],
    /// The root of the next committee seat table.
    #[serde(with = "hex32")]
    pub seats_root: [u8; 32],
}

/// Two lane set roots and the certified checkpoint they were reached through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochSets {
    /// That checkpoint. The sets certify only above it.
    pub checkpoint: u64,
    /// Lane A's set root.
    #[serde(with = "hex32")]
    pub lane_a_root: [u8; 32],
    /// The committee's set root.
    #[serde(with = "hex32")]
    pub lane_b_root: [u8; 32],
}

impl EpochSets {
    /// Whether these sets may certify `subject`.
    fn certify(&self, subject: &LdfSubject) -> bool {
        subject.height > self.checkpoint
            && subject.lane_a_root == self.lane_a_root
            && subject.lane_b_root == self.lane_b_root
    }
}

/// What a client trusts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdfTrust {
    /// The chain id.
    pub chain_id: u64,
    /// The finality policy.
    pub policy_id: u32,
    /// Blocks between deep locks.
    pub deep_lock_interval: u64,
    /// The height of the anchor (genesis or the last deep lock).
    pub height: u64,
    /// Lane A's trusted set root.
    #[serde(with = "hex32")]
    pub lane_a_root: [u8; 32],
    /// The committee's trusted set root.
    #[serde(with = "hex32")]
    pub lane_b_root: [u8; 32],
    /// The last deep lock's digest (`None` at genesis).
    #[serde(with = "hex_opt32")]
    pub deep_lock: Option<[u8; 32]>,
    /// The committee whose bridge the next deep lock needs.
    pub committee: Vec<LaneMemberWire>,
    /// The lane key schemes the chain had disabled when the trust was taken,
    /// by scheme id: their holders sign with their standby keys. No proof
    /// moves this list. The standby of one lane is from the hash family of the
    /// other, so a client that took either key would fall with one family
    /// alone; a chain that disables a scheme asks its clients for a new trust,
    /// confirmed out of band ([`LdfVerifyError::SchemeDisabled`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_schemes: Vec<u16>,
    /// Blocks per epoch (zero when the trust does not say).
    #[serde(default)]
    pub epoch_blocks: u64,
    /// The highest checkpoint [`follow_checkpoint`] or [`follow_deep_lock`]
    /// verified.
    #[serde(default)]
    pub verified_height: u64,
    /// The sets in force since a rotation took them past the anchor's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_sets: Option<EpochSets>,
    /// The sets the chain committed for the next epoch, not yet seen to
    /// certify: it hands over to them once the checkpoint that committed them
    /// is final on chain, which can be a few checkpoints later, so the sets
    /// in force stay good until the first checkpoint these certify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_sets: Option<EpochSets>,
}

impl LdfTrust {
    /// Whether the client reached the sets that certified `subject`: the ones
    /// in force, the ones the chain is about to hand over to, or the anchor's
    /// for a checkpoint before the first rotation the client followed.
    fn admits(&self, subject: &LdfSubject) -> bool {
        let anchored =
            subject.lane_a_root == self.lane_a_root && subject.lane_b_root == self.lane_b_root;
        self.current_sets.map_or(anchored, |sets| {
            sets.certify(subject) || (anchored && subject.height <= sets.checkpoint)
        }) || self.next_sets.is_some_and(|sets| sets.certify(subject))
    }

    /// The lane A set root in force as far as the client followed the chain.
    /// exposed for: `mobile/core`, which binds its anchor's set hash to it.
    #[must_use]
    pub fn lane_a_in_force(&self) -> [u8; 32] {
        self.current_sets
            .map_or(self.lane_a_root, |sets| sets.lane_a_root)
    }

    /// The epoch of `height`, when the trust names the epoch length.
    #[must_use]
    pub const fn epoch_of(&self, height: u64) -> Option<u64> {
        height.checked_div(self.epoch_blocks)
    }
}

/// A checkpoint that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLdfCheckpoint {
    /// The checkpoint height.
    pub height: u64,
    /// The checkpoint block hash.
    pub block_hash: [u8; 32],
    /// The state root after it.
    pub state_root: [u8; 32],
    /// The certificate digest the chain commits.
    pub certificate_digest: [u8; 32],
}

/// Why a proof was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdfVerifyError {
    /// The proof names another chain or policy.
    WrongChain,
    /// The certified sets are not the trusted ones (follow a deep lock).
    SetsNotTrusted,
    /// The supplied member list does not hash to the root the subject names.
    SetRootMismatch,
    /// A member list names an id twice.
    DuplicateMember,
    /// A lane key does not decode, or belongs to the other lane.
    BadKey,
    /// A signer is not in its lane.
    UnknownSigner,
    /// A signer appears twice.
    DuplicateSigner,
    /// A signature did not verify under the key the signer signs with there.
    BadSignature,
    /// A member signed with its standby key: the chain disabled a lane scheme
    /// the trust still counts on. The client needs a new trust.
    SchemeDisabled,
    /// A lane holds less than its quorum.
    NoQuorum,
    /// The height does not move the trust forward.
    NotForward,
    /// The proof is not a deep lock, or not at a deep lock height.
    NotDeepLock,
    /// The deep lock does not name the trusted one, or misses its bridge.
    BrokenChain,
    /// The next lane sets are not the ones the certified block commits.
    BadRotation,
    /// A node served nothing that leads from the trusted sets to the
    /// checkpoint.
    Unreachable,
}

impl core::fmt::Display for LdfVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::WrongChain => "the proof names another chain or finality policy",
            Self::SetsNotTrusted => {
                "the certified lane sets are not the trusted ones: follow the next deep lock"
            }
            Self::SetRootMismatch => "a member list does not hash to the root it claims",
            Self::DuplicateMember => "a member list names an id twice",
            Self::BadKey => "a lane key does not decode or belongs to the other lane",
            Self::UnknownSigner => "a signer is not a member of its lane",
            Self::DuplicateSigner => "a signer appears twice",
            Self::BadSignature => "a lane signature does not verify",
            Self::SchemeDisabled => {
                "the lanes sign with their standby keys: the chain disabled a lane scheme, \
                 confirm a new trust"
            }
            Self::NoQuorum => "a lane holds less than its quorum",
            Self::NotForward => "the height does not move the trust forward",
            Self::NotDeepLock => "the proof is not a deep lock at a deep lock height",
            Self::BrokenChain => {
                "the deep lock does not follow the trusted one or misses its bridge"
            }
            Self::BadRotation => "the next lane sets are not the ones the certified block commits",
            Self::Unreachable => {
                "the node serves nothing that leads from the trusted lane sets to the checkpoint"
            }
        })
    }
}

impl VerifiedLdfCheckpoint {
    /// The checkpoint as JSON: `{"height", "blockHash", "stateRoot",
    /// "certificateDigest"}`, the hashes in lowercase hex.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"height\":{},\"blockHash\":\"{}\",\"stateRoot\":\"{}\",\"certificateDigest\":\"{}\"}}",
            self.height,
            hex::encode(self.block_hash),
            hex::encode(self.state_root),
            hex::encode(self.certificate_digest)
        )
    }
}

/// The BUDL parameter row of a decoded lane key (the node's `BudlRow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BudlRowWire {
    L5,
    TestFast,
    L5W8,
    TestFastW8,
}

/// A decoded lane key.
#[derive(Debug, PartialEq, Eq)]
enum LaneKeyWire {
    Budl {
        row: BudlRowWire,
        param: [u8; 16],
        root: [u8; 32],
        window: u64,
        era_start: u64,
    },
    Lms {
        public_key: Vec<u8>,
        era_start: u64,
    },
}

/// The leaves a slot spends: one block message, one finality message.
const LANE_ROLES: u64 = 2;
/// The role of a finality message among a slot's leaves.
const FINALITY_ROLE: u64 = 1;

fn read_u32(bytes: &[u8], at: &mut usize) -> Option<u32> {
    let slice = bytes.get(*at..*at + 4)?;
    *at += 4;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let slice = bytes.get(*at..*at + 8)?;
    *at += 8;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

impl LaneKeyWire {
    /// Decode the node's canonical lane key encoding (bincode, fixed-width
    /// integers, no trailing bytes).
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_LANE_KEY_BYTES {
            return None;
        }
        let mut at = 0usize;
        let key = match read_u32(bytes, &mut at)? {
            0 => {
                let row = match read_u32(bytes, &mut at)? {
                    0 => BudlRowWire::L5,
                    1 => BudlRowWire::TestFast,
                    2 => BudlRowWire::L5W8,
                    3 => BudlRowWire::TestFastW8,
                    _ => return None,
                };
                let param: [u8; 16] = bytes.get(at..at + 16)?.try_into().ok()?;
                at += 16;
                let root: [u8; 32] = bytes.get(at..at + 32)?.try_into().ok()?;
                at += 32;
                let window = read_u64(bytes, &mut at)?;
                let era_start = read_u64(bytes, &mut at)?;
                Self::Budl {
                    row,
                    param,
                    root,
                    window,
                    era_start,
                }
            }
            1 => {
                let len = usize::try_from(read_u64(bytes, &mut at)?).ok()?;
                let public_key = bytes.get(at..at.checked_add(len)?)?.to_vec();
                at += len;
                let era_start = read_u64(bytes, &mut at)?;
                Self::Lms {
                    public_key,
                    era_start,
                }
            }
            _ => return None,
        };
        (at == bytes.len()).then_some(key)
    }

    const fn lane_tag(&self) -> u8 {
        match self {
            Self::Budl { .. } => LANE_A_TAG,
            Self::Lms { .. } => LANE_B_TAG,
        }
    }

    /// The key's identifier in the chain's scheme table (the node's
    /// `LaneKey::scheme_id`).
    fn scheme_id(&self) -> u16 {
        use budlum_budl::lms::{LmotsType, LmsHeight, LmsPublicKey};
        match self {
            Self::Budl { row, .. } => match row {
                BudlRowWire::L5 => 0x0411,
                BudlRowWire::L5W8 => 0x0415,
                BudlRowWire::TestFast | BudlRowWire::TestFastW8 => 0x0414,
            },
            Self::Lms { public_key, .. } => match LmsPublicKey::from_bytes(public_key) {
                Ok(pk) if pk.ots == LmotsType::W8 && pk.height == LmsHeight::H10 => 0x0212,
                Ok(pk) if pk.ots == LmotsType::W8 => 0x0211,
                _ => 0x0210,
            },
        }
    }

    /// The leaves of the key's tree and the slot each one signs.
    fn leaf_map(&self) -> budlum_budl::LeafMap {
        use budlum_budl::lms::LmsPublicKey;
        use budlum_budl::params::ParamsTestFast;
        use budlum_budl::{BudlParams, EpochWindow, ParamsL5, ParamsL5W8, ParamsTestFastW8};
        let (window, era_start, leaves) = match self {
            Self::Budl {
                row,
                window,
                era_start,
                ..
            } => {
                let log2 = match row {
                    BudlRowWire::L5 => ParamsL5::T_LOG2,
                    BudlRowWire::TestFast => ParamsTestFast::T_LOG2,
                    BudlRowWire::L5W8 => ParamsL5W8::T_LOG2,
                    BudlRowWire::TestFastW8 => ParamsTestFastW8::T_LOG2,
                };
                (*window, *era_start, 1u64 << log2)
            }
            Self::Lms {
                public_key,
                era_start,
            } => {
                let leaves = LmsPublicKey::from_bytes(public_key)
                    .map_or(0, |pk| u64::from(pk.height.leaves()));
                (1, *era_start, leaves)
            }
        };
        budlum_budl::LeafMap {
            window: EpochWindow(window),
            era_start,
            leaves,
            roles: LANE_ROLES,
        }
    }

    /// Whether the era of the key holds the slot of `height`.
    fn covers(&self, height: u64) -> bool {
        let map = self.leaf_map();
        map.chain_epoch(height)
            .is_ok_and(|slot| (map.era_start..map.era_end()).contains(&slot))
    }

    /// The height of the slot whose finality leaf `signature` carries, when it
    /// is a signature of the key's family.
    fn finality_height(&self, signature: &[u8]) -> Option<u64> {
        use budlum_budl::params::ParamsTestFast;
        use budlum_budl::sign::BudlSignature;
        use budlum_budl::{ParamsL5, ParamsL5W8, ParamsTestFastW8};
        macro_rules! leaf {
            ($params:ty) => {
                BudlSignature::<$params>::from_bytes(signature).ok()?.epoch
            };
        }
        let leaf = match self {
            Self::Budl { row, .. } => match row {
                BudlRowWire::L5 => leaf!(ParamsL5),
                BudlRowWire::TestFast => leaf!(ParamsTestFast),
                BudlRowWire::L5W8 => leaf!(ParamsL5W8),
                BudlRowWire::TestFastW8 => leaf!(ParamsTestFastW8),
            },
            Self::Lms { .. } => budlum_budl::lms::signature_leaf(signature).ok()?,
        };
        let map = self.leaf_map();
        let (slot, role) = map.epoch_and_role_of(leaf).ok()?;
        (role == FINALITY_ROLE).then(|| slot.saturating_mul(map.window.0))
    }

    fn digest(&self) -> [u8; 32] {
        match self {
            Self::Budl {
                row,
                param,
                root,
                window,
                era_start,
            } => hash_fields(&[
                b"BDLM_LANE_KEY_V2",
                &[LANE_A_TAG, *row as u8],
                param,
                root,
                &window.to_le_bytes(),
                &era_start.to_le_bytes(),
            ]),
            Self::Lms {
                public_key,
                era_start,
            } => hash_fields(&[
                b"BDLM_LANE_KEY_V2",
                &[LANE_B_TAG],
                public_key,
                &era_start.to_le_bytes(),
            ]),
        }
    }

    /// Verify a finality-role signature made at the slot of
    /// `height`: the leaf the signature carries must be
    /// `2 * (slot - era_start) + 1`.
    fn verify(&self, height: u64, message: &[u8], signature: &[u8]) -> bool {
        use budlum_budl::lms::{self, LmsPublicKey};
        use budlum_budl::params::ParamsTestFast;
        use budlum_budl::{ParamsL5, ParamsL5W8, ParamsTestFastW8};
        match self {
            Self::Budl {
                row,
                param,
                root,
                window,
                era_start,
            } => {
                let key = (*param, *root, *window, *era_start);
                match row {
                    BudlRowWire::L5 => budl_verify::<ParamsL5>(key, height, message, signature),
                    BudlRowWire::TestFast => {
                        budl_verify::<ParamsTestFast>(key, height, message, signature)
                    }
                    BudlRowWire::L5W8 => budl_verify::<ParamsL5W8>(key, height, message, signature),
                    BudlRowWire::TestFastW8 => {
                        budl_verify::<ParamsTestFastW8>(key, height, message, signature)
                    }
                }
            }
            Self::Lms {
                public_key,
                era_start,
            } => {
                let Ok(q) = lms::signature_leaf(signature) else {
                    return false;
                };
                let expected = height
                    .checked_sub(*era_start)
                    .and_then(|offset| offset.checked_mul(LANE_ROLES))
                    .and_then(|leaf| leaf.checked_add(FINALITY_ROLE));
                expected == Some(u64::from(q))
                    && LmsPublicKey::from_bytes(public_key)
                        .is_ok_and(|pk| lms::verify(&pk, message, signature).is_ok())
            }
        }
    }
}

fn budl_verify<P: budlum_budl::BudlParams>(
    key: ([u8; 16], [u8; 32], u64, u64),
    height: u64,
    message: &[u8],
    signature: &[u8],
) -> bool {
    use budlum_budl::sign::{verify_role, BudlPublicKey, BudlSignature};
    use budlum_budl::{CanonicalHash, EpochWindow};
    let (param, root, window, era_start) = key;
    let pk =
        BudlPublicKey::<P>::from_parts_in_era(param, root, EpochWindow(window), P::NAME, era_start)
            .with_roles(LANE_ROLES);
    BudlSignature::<P>::from_bytes(signature).is_ok_and(|sig| {
        verify_role::<CanonicalHash, P>(&pk, height, FINALITY_ROLE, message, &sig).is_ok()
    })
}

/// A keyed Merkle root (the node's `KeyedMerkle`): leaves in key order,
/// `H(domain, 0x00, key, value)`, nodes `H(domain, 0x01, left, right)`, an
/// unpaired node moves up, the empty tree is `H(domain, 0x02)`.
#[must_use]
pub fn keyed_root(domain: &[u8], leaves: &[([u8; 32], [u8; 32])]) -> [u8; 32] {
    let mut sorted: Vec<&([u8; 32], [u8; 32])> = leaves.iter().collect();
    sorted.sort_by_key(|leaf| leaf.0);
    let mut level: Vec<[u8; 32]> = sorted
        .iter()
        .map(|(k, v)| hash_fields(&[domain, &[0x00], k, v]))
        .collect();
    if level.is_empty() {
        return hash_fields(&[domain, &[0x02]]);
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => hash_fields(&[domain, &[0x01], l, r]),
                [single] => *single,
                _ => [0u8; 32],
            })
            .collect();
    }
    level[0]
}

/// A lane set's root from its member list.
///
/// # Errors
///
/// A repeated id or a key that does not decode.
pub fn lane_root(members: &[LaneMemberWire]) -> Result<[u8; 32], LdfVerifyError> {
    let mut leaves = Vec::with_capacity(members.len());
    for m in members {
        if leaves.iter().any(|(id, _)| *id == m.id) {
            return Err(LdfVerifyError::DuplicateMember);
        }
        leaves.push((m.id, m.leaf()?));
    }
    Ok(keyed_root(LANE_SET_DOMAIN, &leaves))
}

fn signer_root(signers: &[LaneSignature]) -> [u8; 32] {
    let leaves: Vec<([u8; 32], [u8; 32])> = signers.iter().map(|s| (s.member, [1u8; 32])).collect();
    keyed_root(SIGNERS_DOMAIN, &leaves)
}

impl LdfCertificateWire {
    /// The certificate digest: subject and signer sets.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields(&[
            b"BDLM_LDF_CERT_V1",
            &self.subject.digest(),
            &signer_root(&self.lane_a),
            &signer_root(&self.lane_b),
        ])
    }
}

/// The deep lock digest of a certificate and its link.
#[must_use]
pub fn deep_lock_digest(certificate_digest: &[u8; 32], previous: Option<[u8; 32]>) -> [u8; 32] {
    hash_fields(&[
        b"BDLM_DEEP_LOCK_V1",
        certificate_digest,
        &previous.unwrap_or([0u8; 32]),
    ])
}

/// The bytes a deep lock's bridge signers sign.
#[must_use]
pub fn bridge_message(previous: &[u8; 32], subject_digest: &[u8; 32]) -> Vec<u8> {
    let mut m = b"BDLM_DEEP_LOCK_BRIDGE_V1".to_vec();
    m.extend_from_slice(previous);
    m.extend_from_slice(subject_digest);
    m
}

/// How much of a lane's weight must sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quorum {
    /// Two thirds (`signed * 3 >= total * 2`): a certificate lane.
    TwoThirds,
    /// More than a third (`signed * 3 > total`): a deep lock bridge.
    OverOneThird,
}

impl Quorum {
    /// Whether `signed` out of `total` reaches this quorum. `total` is `None`
    /// when the weights do not fit: no share of such a set is known, so
    /// nothing reaches it. Divides instead of multiplying, because a product
    /// that saturates would let a third of a very heavy set pass for two.
    #[must_use]
    pub(crate) fn reached(self, signed: u128, total: Option<u128>) -> bool {
        let Some(total) = total.filter(|t| *t > 0) else {
            return false;
        };
        match self {
            // ceil(2t / 3) = t - floor(t / 3)
            Self::TwoThirds => signed >= total - total / 3,
            Self::OverOneThird => signed > total / 3,
        }
    }
}

/// The sum of the weights, or `None` when it does not fit.
pub(crate) fn total_weight(mut weights: impl Iterator<Item = u128>) -> Option<u128> {
    weights.try_fold(0u128, u128::checked_add)
}

/// The slot whose finality leaf a lane signature spends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedAt {
    /// The slot of this height: a checkpoint's attestation.
    Slot(u64),
    /// Any later slot than the one of this height: a deep lock's bridge. The
    /// member spent the leaf of the deep lock's own slot on its attestation.
    After(u64),
}

impl SignedAt {
    /// The height of the slot `signature` of a member with `keys` belongs to.
    fn height(self, keys: &[LaneKeyWire], signature: &[u8]) -> Option<u64> {
        match self {
            Self::Slot(height) => Some(height),
            Self::After(height) => keys
                .iter()
                .find_map(|key| key.finality_height(signature).filter(|at| *at > height)),
        }
    }
}

/// Verify one lane's signatures over `message` against its member list and
/// count them toward `quorum`, which is measured against the weight of the
/// whole list. `disabled_schemes` are the lane schemes the chain disabled
/// ([`LdfTrust::disabled_schemes`]).
///
/// # Errors
///
/// A repeated or unknown signer, a key of the other lane, a signature that
/// does not verify, or a quorum that is not reached.
pub fn verify_lane(
    lane_tag: u8,
    set: &[LaneMemberWire],
    signed_at: SignedAt,
    message: &[u8],
    signatures: &[LaneSignature],
    quorum: Quorum,
    disabled_schemes: &[u16],
) -> Result<(), LdfVerifyError> {
    let total = total_weight(set.iter().map(|m| m.weight));
    let mut seen: Vec<[u8; 32]> = Vec::with_capacity(signatures.len());
    let mut signed = 0u128;
    for s in signatures {
        if seen.contains(&s.member) {
            return Err(LdfVerifyError::DuplicateSigner);
        }
        seen.push(s.member);
        let member = set
            .iter()
            .find(|m| m.id == s.member)
            .ok_or(LdfVerifyError::UnknownSigner)?;
        let keys = member.keys()?;
        if keys.first().map(LaneKeyWire::lane_tag) != Some(lane_tag) {
            return Err(LdfVerifyError::BadKey);
        }
        let at = signed_at
            .height(&keys, &s.signature)
            .ok_or(LdfVerifyError::BadSignature)?;
        let by = |key: &LaneKeyWire| key.verify(at, message, &s.signature);
        if !live_key(&keys, at, disabled_schemes).is_some_and(by) {
            // The other family signs only for a chain that disabled this
            // lane's: say so instead of calling the signature bad.
            let standby = keys
                .iter()
                .any(|key| key.lane_tag() != lane_tag && key.covers(at) && by(key));
            return Err(if standby {
                LdfVerifyError::SchemeDisabled
            } else {
                LdfVerifyError::BadSignature
            });
        }
        signed = signed.saturating_add(member.weight);
    }
    if quorum.reached(signed, total) {
        Ok(())
    } else {
        Err(LdfVerifyError::NoQuorum)
    }
}

/// Verify a certificate against the member lists the proof carries: both
/// lists must hash to the roots the subject names, and both lanes must reach
/// two thirds. `disabled_schemes` as in [`verify_lane`]. Returns the
/// certificate digest.
///
/// # Errors
///
/// [`LdfVerifyError`].
pub fn verify_certificate(
    certificate: &LdfCertificateWire,
    lane_a_set: &[LaneMemberWire],
    lane_b_set: &[LaneMemberWire],
    disabled_schemes: &[u16],
) -> Result<[u8; 32], LdfVerifyError> {
    let subject = &certificate.subject;
    if lane_root(lane_a_set)? != subject.lane_a_root
        || lane_root(lane_b_set)? != subject.lane_b_root
    {
        return Err(LdfVerifyError::SetRootMismatch);
    }
    verify_lane(
        LANE_A_TAG,
        lane_a_set,
        SignedAt::Slot(subject.height),
        &subject.message(LANE_A_TAG),
        &certificate.lane_a,
        Quorum::TwoThirds,
        disabled_schemes,
    )?;
    verify_lane(
        LANE_B_TAG,
        lane_b_set,
        SignedAt::Slot(subject.height),
        &subject.message(LANE_B_TAG),
        &certificate.lane_b,
        Quorum::TwoThirds,
        disabled_schemes,
    )?;
    Ok(certificate.digest())
}

/// Verify one checkpoint certified by the trusted sets.
///
/// # Errors
///
/// Another chain or policy, sets the client does not trust, a height below
/// the anchor, or a certificate that does not verify.
pub fn verify_ldf_checkpoint(
    trust: &LdfTrust,
    proof: &LdfCheckpointProof,
) -> Result<VerifiedLdfCheckpoint, LdfVerifyError> {
    let subject = &proof.certificate.subject;
    if subject.chain_id != trust.chain_id || subject.policy_id != trust.policy_id {
        return Err(LdfVerifyError::WrongChain);
    }
    if !trust.admits(subject) {
        return Err(LdfVerifyError::SetsNotTrusted);
    }
    if subject.height < trust.height {
        return Err(LdfVerifyError::NotForward);
    }
    let certificate_digest = verify_certificate(
        &proof.certificate,
        &proof.lane_a_set,
        &proof.lane_b_set,
        &trust.disabled_schemes,
    )?;
    Ok(VerifiedLdfCheckpoint {
        height: subject.height,
        block_hash: subject.block_hash,
        state_root: subject.state_root,
        certificate_digest,
    })
}

/// Verify one checkpoint and move the trust with it: a checkpoint the next
/// sets certified puts them in force, and the rotation it carries makes the
/// committed sets the next ones. A checkpoint below the highest one verified
/// so far is verified and moves nothing.
///
/// A client that follows the first certified checkpoint after every block
/// that commits a rotation (`bud_getLdfRotationProof`) before it jumps ahead
/// reaches every set the chain hands over to.
///
/// # Errors
///
/// Every refusal of [`verify_ldf_checkpoint`], and
/// [`LdfVerifyError::BadRotation`] when the rotation is not the one the
/// certified block, or a block its headers lead back to, commits.
pub fn follow_checkpoint(
    trust: &LdfTrust,
    proof: &LdfCheckpointProof,
) -> Result<(LdfTrust, VerifiedLdfCheckpoint), LdfVerifyError> {
    let verified = verify_ldf_checkpoint(trust, proof)?;
    let subject = &proof.certificate.subject;
    let committed = proof
        .rotation
        .as_ref()
        .map(|rotation| committed_sets(subject, rotation))
        .transpose()?;
    let mut next = trust.clone();
    if verified.height <= trust.verified_height {
        return Ok((next, verified));
    }
    next.verified_height = verified.height;
    if let Some(reached) = trust.next_sets.filter(|sets| sets.certify(subject)) {
        next.current_sets = Some(reached);
        next.next_sets = None;
    }
    if committed.is_some() {
        next.next_sets = committed;
    }
    Ok((next, verified))
}

/// The sets a rotation opens from the block hash the certificate signs.
fn committed_sets(
    subject: &LdfSubject,
    rotation: &LdfRotationWire,
) -> Result<EpochSets, LdfVerifyError> {
    let root = linked_rotation_root(
        &rotation.links,
        &rotation.header_fields,
        &subject.block_hash,
    )
    .map_err(|_| LdfVerifyError::BadRotation)?;
    let (lane_a_root, lane_b_root) = (rotation.next_lane_a_root, rotation.next_lane_b_root);
    if next_lane_set_root(&lane_a_root, &lane_b_root, &rotation.seats_root) != root {
        return Err(LdfVerifyError::BadRotation);
    }
    Ok(EpochSets {
        checkpoint: subject.height,
        lane_a_root,
        lane_b_root,
    })
}

/// Move the anchor to the next deep lock. The sets the client reached
/// through rotations past the deep lock stay in force, and a deep lock ahead
/// of everything verified brings the rotation the chain waits for with it.
///
/// # Errors
///
/// Not a deep lock, a height that does not move forward, a broken link to the
/// trusted deep lock, a bridge without more than one third of the trusted
/// committee, a certificate that does not verify against the sets it names,
/// or a rotation its block does not commit. The first deep lock (trust at
/// genesis) must be certified by sets the client reached from genesis and
/// carries no bridge.
pub fn follow_deep_lock(
    trust: &LdfTrust,
    proof: &LdfCheckpointProof,
) -> Result<LdfTrust, LdfVerifyError> {
    let subject = &proof.certificate.subject;
    if subject.chain_id != trust.chain_id || subject.policy_id != trust.policy_id {
        return Err(LdfVerifyError::WrongChain);
    }
    let deep = proof
        .deep_lock
        .as_ref()
        .ok_or(LdfVerifyError::NotDeepLock)?;
    let h = subject.height;
    anchors_at(trust, h)?;
    let certificate_digest = verify_certificate(
        &proof.certificate,
        &proof.lane_a_set,
        &proof.lane_b_set,
        &trust.disabled_schemes,
    )?;
    match trust.deep_lock {
        None => {
            if deep.previous.is_some() || !deep.bridge.is_empty() {
                return Err(LdfVerifyError::BrokenChain);
            }
            if !trust.admits(subject) {
                return Err(LdfVerifyError::SetsNotTrusted);
            }
        }
        Some(previous) => {
            if deep.previous != Some(previous) || deep.bridge.is_empty() {
                return Err(LdfVerifyError::BrokenChain);
            }
            if lane_root(&trust.committee)? != trust.lane_b_root {
                return Err(LdfVerifyError::SetRootMismatch);
            }
            verify_lane(
                LANE_B_TAG,
                &trust.committee,
                SignedAt::After(h),
                &bridge_message(&previous, &subject.digest()),
                &deep.bridge,
                Quorum::OverOneThird,
                &trust.disabled_schemes,
            )?;
        }
    }
    let committed = proof
        .rotation
        .as_ref()
        .map(|rotation| committed_sets(subject, rotation))
        .transpose()?;
    // A deep lock the client already walked past says nothing new about the
    // sets in force now. One ahead of it is the state of the chain at `h`:
    // its own sets, and the committed ones it does not certify with yet.
    let (current_sets, next_sets) = if trust.verified_height >= h {
        (trust.current_sets, trust.next_sets)
    } else {
        let waiting = trust
            .next_sets
            .filter(|sets| trust.admits(subject) && !sets.certify(subject));
        (None, committed.or(waiting))
    };
    Ok(LdfTrust {
        current_sets,
        next_sets,
        ..anchored_at(trust, proof, &certificate_digest, deep.previous)
    })
}

/// Take one proof as far as it leads, for a client that keeps no walk of its
/// own ([`crate::follow::LdfFollower`]): the deep lock it carries becomes the
/// anchor over its bridge, or because the sets the client already admits
/// certified it, and the checkpoint moves the sets in force.
///
/// A deep lock the client has no bridge to, such as the second one of a chain
/// it follows from genesis through the epochs, is still a checkpoint. Its
/// certificate decides, not the missing link.
///
/// # Errors
///
/// With a deep lock, the refusal of [`follow_deep_lock`] when neither way
/// leads on; without one, every refusal of [`follow_checkpoint`].
pub fn advance(
    trust: &LdfTrust,
    proof: &LdfCheckpointProof,
) -> Result<(LdfTrust, VerifiedLdfCheckpoint), LdfVerifyError> {
    let Some(deep) = &proof.deep_lock else {
        return follow_checkpoint(trust, proof);
    };
    match follow_deep_lock(trust, proof) {
        Ok(anchored) => follow_checkpoint(&anchored, proof),
        Err(unlinked) => {
            let (next, verified) = follow_checkpoint(trust, proof).map_err(|_| unlinked)?;
            let next = if anchors_at(trust, verified.height).is_ok() {
                anchored_at(&next, proof, &verified.certificate_digest, deep.previous)
            } else {
                next
            };
            Ok((next, verified))
        }
    }
}

/// Take a deep lock as the anchor on the strength of its certificate alone:
/// the sets that signed it are ones the client reached itself, so it needs no
/// bridge. A client that follows every epoch keeps its anchor fresh this way
/// and can follow the next deep locks after an absence.
///
/// The deep lock before it is the node's word, which no lane set signs. A
/// false one costs the client that short way and nothing else: no later deep
/// lock follows the anchor, and the client walks the epochs.
///
/// # Errors
///
/// Every refusal of [`verify_ldf_checkpoint`], [`LdfVerifyError::NotDeepLock`]
/// for a checkpoint without a deep lock record and
/// [`LdfVerifyError::NotForward`] for one that is not past the anchor.
pub fn adopt_deep_lock(
    trust: &LdfTrust,
    proof: &LdfCheckpointProof,
) -> Result<LdfTrust, LdfVerifyError> {
    let h = proof.certificate.subject.height;
    let deep = proof
        .deep_lock
        .as_ref()
        .ok_or(LdfVerifyError::NotDeepLock)?;
    anchors_at(trust, h)?;
    let (next, verified) = follow_checkpoint(trust, proof)?;
    Ok(anchored_at(
        &next,
        proof,
        &verified.certificate_digest,
        deep.previous,
    ))
}

/// Whether a deep lock can stand at `height` and moves the anchor forward.
fn anchors_at(trust: &LdfTrust, height: u64) -> Result<(), LdfVerifyError> {
    if height == 0 || height.checked_rem(trust.deep_lock_interval) != Some(0) {
        return Err(LdfVerifyError::NotDeepLock);
    }
    if height <= trust.height {
        return Err(LdfVerifyError::NotForward);
    }
    Ok(())
}

/// `trust` with the deep lock of `proof` as its anchor.
fn anchored_at(
    trust: &LdfTrust,
    proof: &LdfCheckpointProof,
    certificate_digest: &[u8; 32],
    previous: Option<[u8; 32]>,
) -> LdfTrust {
    let subject = &proof.certificate.subject;
    LdfTrust {
        height: subject.height,
        lane_a_root: subject.lane_a_root,
        lane_b_root: subject.lane_b_root,
        deep_lock: Some(deep_lock_digest(certificate_digest, previous)),
        committee: proof.lane_b_set.clone(),
        verified_height: trust.verified_height.max(subject.height),
        ..trust.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quorum_is_the_same_share_at_every_weight() {
        for total in 1u128..200 {
            for signed in 0..=total {
                assert_eq!(
                    Quorum::TwoThirds.reached(signed, Some(total)),
                    signed * 3 >= total * 2
                );
                assert_eq!(
                    Quorum::OverOneThird.reached(signed, Some(total)),
                    signed * 3 > total
                );
            }
        }
        // A third of the heaviest set is not two thirds of it.
        let third = u128::MAX / 3;
        assert!(!Quorum::TwoThirds.reached(third + 1, Some(u128::MAX)));
        assert!(Quorum::TwoThirds.reached(third * 2, Some(u128::MAX)));
        assert!(!Quorum::OverOneThird.reached(third, Some(u128::MAX)));
        assert!(!Quorum::TwoThirds.reached(0, Some(0)));
        // Weights that do not fit have no known share.
        assert_eq!(total_weight([u128::MAX, 1].into_iter()), None);
        assert!(!Quorum::OverOneThird.reached(u128::MAX, None));
    }

    #[test]
    fn the_keyed_root_matches_its_definition() {
        let empty = keyed_root(b"D", &[]);
        assert_eq!(empty, hash_fields(&[b"D", &[0x02]]));
        let a = ([1u8; 32], [2u8; 32]);
        let b = ([0u8; 32], [3u8; 32]);
        let la = hash_fields(&[b"D", &[0x00], &a.0, &a.1]);
        let lb = hash_fields(&[b"D", &[0x00], &b.0, &b.1]);
        assert_eq!(
            keyed_root(b"D", &[a, b]),
            hash_fields(&[b"D", &[0x01], &lb, &la])
        );
        let c = ([2u8; 32], [4u8; 32]);
        let lc = hash_fields(&[b"D", &[0x00], &c.0, &c.1]);
        assert_eq!(
            keyed_root(b"D", &[c, a, b]),
            hash_fields(&[b"D", &[0x01], &hash_fields(&[b"D", &[0x01], &lb, &la]), &lc])
        );
    }

    #[test]
    fn a_lane_key_decodes_only_in_its_canonical_form() {
        let mut lms = 1u32.to_le_bytes().to_vec();
        lms.extend_from_slice(&3u64.to_le_bytes());
        lms.extend_from_slice(&[7, 8, 9]);
        assert!(
            LaneKeyWire::decode(&lms).is_none(),
            "an LMS key names its era"
        );
        lms.extend_from_slice(&11u64.to_le_bytes());
        assert_eq!(
            LaneKeyWire::decode(&lms),
            Some(LaneKeyWire::Lms {
                public_key: vec![7, 8, 9],
                era_start: 11
            })
        );
        let mut trailing = lms.clone();
        trailing.push(0);
        assert!(LaneKeyWire::decode(&trailing).is_none());
        let mut budl = 0u32.to_le_bytes().to_vec();
        budl.extend_from_slice(&2u32.to_le_bytes());
        budl.extend_from_slice(&[4u8; 16]);
        budl.extend_from_slice(&[5u8; 32]);
        budl.extend_from_slice(&40u64.to_le_bytes());
        assert!(
            LaneKeyWire::decode(&budl).is_none(),
            "a BUDL key names its era"
        );
        budl.extend_from_slice(&7u64.to_le_bytes());
        assert!(matches!(
            LaneKeyWire::decode(&budl),
            Some(LaneKeyWire::Budl {
                row: BudlRowWire::L5W8,
                param,
                window: 40,
                era_start: 7,
                ..
            }) if param == [4u8; 16]
        ));
        let mut bad_row = budl.clone();
        bad_row[4] = 9;
        assert!(LaneKeyWire::decode(&bad_row).is_none());
        assert!(LaneKeyWire::decode(&2u32.to_le_bytes()).is_none());
    }

    #[test]
    fn a_proof_for_untrusted_sets_or_another_chain_is_refused() {
        let subject = LdfSubject {
            chain_id: 1,
            height: 10,
            block_hash: [1; 32],
            lock_hash: [2; 32],
            state_root: [3; 32],
            prev_certificate: [0; 32],
            lane_a_root: [4; 32],
            lane_b_root: [5; 32],
            policy_id: 1,
        };
        let proof = LdfCheckpointProof {
            certificate: LdfCertificateWire {
                subject,
                lane_a: Vec::new(),
                lane_b: Vec::new(),
            },
            lane_a_set: Vec::new(),
            lane_b_set: Vec::new(),
            deep_lock: None,
            rotation: None,
            disabled_schemes: Vec::new(),
        };
        let mut trust = LdfTrust {
            chain_id: 2,
            policy_id: 1,
            deep_lock_interval: 10,
            height: 0,
            lane_a_root: [4; 32],
            lane_b_root: [5; 32],
            deep_lock: None,
            committee: Vec::new(),
            disabled_schemes: Vec::new(),
            epoch_blocks: 0,
            verified_height: 0,
            current_sets: None,
            next_sets: None,
        };
        assert_eq!(
            verify_ldf_checkpoint(&trust, &proof),
            Err(LdfVerifyError::WrongChain)
        );
        trust.chain_id = 1;
        trust.lane_b_root = [6; 32];
        assert_eq!(
            verify_ldf_checkpoint(&trust, &proof),
            Err(LdfVerifyError::SetsNotTrusted)
        );
        trust.lane_b_root = [5; 32];
        assert_eq!(
            verify_ldf_checkpoint(&trust, &proof),
            Err(LdfVerifyError::SetRootMismatch)
        );
        assert_eq!(
            follow_deep_lock(&trust, &proof),
            Err(LdfVerifyError::NotDeepLock)
        );
        let json = serde_json::to_string(&proof).unwrap();
        let back: LdfCheckpointProof = serde_json::from_str(&json).unwrap();
        assert_eq!(back, proof);
    }
}
