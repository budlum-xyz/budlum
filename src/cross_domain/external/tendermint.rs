//! Tendermint and `CometBFT` commit finality: the adapter for the family whose
//! finality is a signed commit.
//!
//! WIRING: standalone ICS-07 bisection header-skip verifier lands
//! with the non-adjacent Tendermint anchor rotation transaction door.
//!
//! # What this adapter verifies, and what it refuses to assume
//!
//! A Tendermint commit is a set of Ed25519 precommits over a canonical vote:
//! `(type, height, round, block id, timestamp, chain id)`. Finality is
//! *protocol* finality - once two thirds of the voting power by consensus has
//! precommitted a block, no conflicting block can be committed at that height
//! without at least a third of the power equivocating, which is slashable
//! evidence in the target chain's own rules.
//!
//! This adapter recomputes that claim from the evidence alone:
//!
//! 1. It re-encodes the canonical vote bytes for every signature from the
//!    header fields it was handed - not from a hash the submitter supplied.
//! 2. It checks every Ed25519 signature against the public key the *validator
//!    set* binds to the signing address, and it checks that binding itself
//!    (`address = SHA256(public_key)[..20]`).
//! 3. It sums the voting power of the distinct signers and requires at least
//!    `2 * total / 3 + 1`, the threshold `CometBFT` itself uses.
//! 4. It refuses duplicate signers, signers outside the set, a zero or
//!    mismatched chain id, a mismatched declared height or state root, and
//!    anything it cannot decode in full.
//!
//! Nothing here trusts a length. A commit full of well-formed signatures that
//! do not verify attests nothing, and the adapter says so instead of counting
//! them.
//!
//! # The canonical encoding
//!
//! Sign bytes are `protoio.MarshalDelimited(CanonicalVote)`: the length of the
//! message as a varint, then the message itself. Two details decide whether a
//! real mainnet commit verifies at all, and both were confirmed against
//! `CometBFT`'s `proto/tendermint/types/canonical.proto` and against live
//! `noble-1` and `cosmoshub-4` commits:
//!
//! - `CanonicalBlockID.part_set_header` carries the **part-set hash**, not only
//!   the part count. A commit that drops it re-encodes different bytes and
//!   every signature fails, which is the correct outcome: the parts are part of
//!   what the validator signed.
//! - Protobuf3 omits scalar fields whose value is zero. A commit at round 0
//!   has **no round field at all** in its sign bytes. An encoder that always
//!   emits `round = 0` produces bytes nobody ever signed.
//!
//! # The block hash is recomputed, because the header is what was signed
//!
//! A commit signs a `block_id`, not a header. Everything else in the evidence -
//! `app_hash`, `validators_hash`, `next_validators_hash`, the commit time - is
//! a field somebody typed into a payload. An adapter that reports `app_hash` as
//! the attested state root, without tying it to the signed `block_id.hash`, is
//! reporting an unauthenticated number with a signature's authority.
//!
//! So the header travels with the evidence and is rehashed here, with
//! `CometBFT`'s own rule (`types/block.go`, `Header.Hash()`): a Merkle tree over
//! fourteen leaves, each leaf being the protobuf encoding of a wrapper -
//! `StringValue` for the chain id, `Int64Value` for the height, `BytesValue`
//! for each hash and the proposer address - with the version, the timestamp and
//! the last block id as their own messages, and the empty-tree/half-split rules
//! of RFC-6962. The rule reproduces the live `noble-1` block hash
//! `8B3E0A7F...5583F394` byte for byte, and that is a test here.
//!
//! With the header hash equal to the signed `block_id.hash`, `app_hash` and
//! `validators_hash` stop being claims and become commitments: they are leaves
//! of the tree the validators signed.

//! # What this adapter does not do
//!
//! - No light-client skip. `required_depth` is one: a single verified commit is
//!   finality for a BFT chain, and pretending otherwise would be theatre.
//! - No unbonding-period validation, no validator-set chaining
//!   (`next_validators_hash` continuity between heights). Those are light-client
//!   properties, not single-commit properties, and claiming them here would be
//!   the overclaim this repository's boundary documents forbid. A caller that
//!   needs them needs a light client, and this adapter does not pretend to be
//!   one.
//! - No post-quantum half. The backing is Ed25519 only, so
//!   [`TendermintFinalityAdapter::is_classical_only_quorum`] is `true` and the
//!   settlement layer's public-network gate
//!   (`refuse_classical_only_quorum_on_public_networks`) applies to a Budlum quorum
//!   built on it. That is stated here so it cannot be discovered later.
//!
//! # WIRING
//!
//! WIRING: `AdapterSpec::TendermintCommit` in
//! [`crate::cross_domain::external::intake`] constructs this adapter, so a
//! registered domain reaches it through the same `register_domain` /
//! `submit_evidence` path every other external domain uses.

use crate::cross_domain::external::selftest::{
    BytePatch, ExpectedRefusal, FaultProbe, RefusalKind,
};
use crate::cross_domain::external::spec::{
    AdapterDescriptor, AdapterError, AdapterId, DomainKey, ExternalFinalityAdapter,
    FinalityAttestation, FinalityKind, RawConsensusEvidence, SecurityBacking, TimeUnit, TrustModel,
    VerificationPolicy,
};
use crate::crypto::facts::ObservedScheme;
use crate::crypto::primitives::verify_signature;
use crate::crypto::scheme::SchemeId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The evidence version this adapter reads.
///
/// Version 2 is the version that carries the header. Version 1 carried a block
/// hash, an app hash and a validator set and no header at all; that layout
/// cannot prove what it attested (see the module note on the header hash), so
/// those payloads are refused as an unread version instead of being
/// reinterpreted. The layout is a bincode struct, so a v1 payload does not
/// decode as a v2 one either - both paths fail closed.
pub const EVIDENCE_VERSION: u32 = 2;

/// A ceiling on the encoded payload, checked before deserialization.
///
/// A mainnet commit with a thousand validators is roughly 100 KiB. The cap is
/// generous enough for that and small enough that a hostile payload cannot ask
/// the decoder for more memory than the node has.
pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024;

/// A commit is finality by itself for a BFT chain: one verified commit is the
/// depth. Declared so a consumer reads the number instead of assuming one.
pub const REQUIRED_DEPTH: u64 = 1;

/// A bound on the validator set size, so a payload cannot make the verifier
/// iterate an unbounded list.
pub const MAX_VALIDATORS: usize = 10_000;

/// A bound on the number of commit signatures, for the same reason.
pub const MAX_SIGNATURES: usize = 10_000;

/// Ed25519 public keys are 32 bytes on the wire, signatures 64.
pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

/// Tendermint validator addresses are the first 20 bytes of
/// `SHA256(public_key)`.
pub const ADDRESS_LEN: usize = 20;

/// `SignedMsgType.SIGNED_MSG_TYPE_PRECOMMIT`, the only vote type a commit
/// carries.
const PRECOMMIT_TYPE: u64 = 2;

const NANOS_PER_SECOND: u32 = 1_000_000_000;

/// Maximum future skew accepted between a commit's timestamp and `policy.now`
/// when freshness enforcement (`policy.max_age != 0`) is active (2 hours).
pub(crate) const MAX_FUTURE_SECONDS: u64 = 7_200;

/// Maximum divergence allowed between the envelope's `commit_time` and the
/// voting-power-weighted median of the verified precommit vote timestamps.
const MAX_COMMIT_TIME_SKEW_SECONDS: u64 = 600;

/// Governance-pinned Tendermint commit anchor binding both `chain_id` and the
/// canonical validator-set digest ([`validator_set_commitment`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedTendermintAnchor {
    pub chain_id: String,
    pub validator_set_hash: [u8; 32],
}

/// `CometBFT`'s `ValidatorSet.Hash()`, recomputed from the set.
///
/// The rule, from `types/validator_set.go`, `types/validator.go` and
/// `crypto/merkle`: each validator is a `SimpleValidator{pub_key,
/// voting_power}` protobuf, leaves are ordered as the set keeps its validators
/// (`ValidatorsByVotingPower`: voting power descending, then address
/// ascending), and the tree is RFC-6962. Ordering by address alone gives a
/// different root for any set whose powers differ, so no real header would
/// ever match it. Using the chain's own rule rather than a
/// Budlum-specific digest matters twice over: the value is the one the header
/// commits to in `validators_hash`, so an operator can pin it straight off any
/// explorer, and the adapter can check the set against the header instead of
/// only against its own arithmetic.
#[must_use]
pub fn validator_set_hash(validators: &[TendermintValidator]) -> [u8; 32] {
    let mut ordered: Vec<TendermintValidator> = validators.to_vec();
    ordered.sort_by(|a, b| {
        b.voting_power
            .cmp(&a.voting_power)
            .then_with(|| a.address.cmp(&b.address))
    });
    let leaves: Vec<Vec<u8>> = ordered.iter().map(simple_validator_bytes).collect();
    merkle_root(&leaves)
}

/// The `SimpleValidator` protobuf bytes one leaf commits to.
fn simple_validator_bytes(validator: &TendermintValidator) -> Vec<u8> {
    let mut public_key = Vec::with_capacity(2 + PUBLIC_KEY_LEN);
    // PublicKey.ed25519 = field 1, wire type 2.
    public_key.push((1 << 3) | 2);
    public_key.push(PUBLIC_KEY_LEN as u8);
    public_key.extend_from_slice(&validator.public_key);

    let mut out = Vec::with_capacity(4 + public_key.len() + 10);
    out.push((1 << 3) | 2);
    put_varint(&mut out, public_key.len() as u64);
    out.extend_from_slice(&public_key);
    put_scalar(&mut out, 2, validator.voting_power);
    out
}

fn merkle_leaf(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0u8]);
    hasher.update(bytes);
    hasher.finalize().into()
}

fn merkle_inner(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([1u8]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn merkle_root(items: &[Vec<u8>]) -> [u8; 32] {
    match items {
        [] => Sha256::digest([]).into(),
        [single] => merkle_leaf(single),
        many => {
            let (left, right) = many.split_at(split_point(many.len()));
            merkle_inner(&merkle_root(left), &merkle_root(right))
        }
    }
}

/// The largest power of two strictly below `len` (`CometBFT` split point).
const fn split_point(len: usize) -> usize {
    let highest = 1usize << (usize::BITS - 1 - len.leading_zeros());
    if highest == len {
        highest >> 1
    } else {
        highest
    }
}

/// `google.protobuf.StringValue`.
fn proto_string_value(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    put_bytes(&mut out, 1, value.as_bytes());
    out
}

/// `google.protobuf.Int64Value`.
fn proto_int64_value(value: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    put_scalar(&mut out, 1, value as u64);
    out
}

/// `google.protobuf.BytesValue`, the wrapper `cdcEncode` uses for header hashes.
fn proto_bytes_value(value: &[u8]) -> Vec<u8> {
    // `cdcEncode` returns nil for an empty item and proto3 omits an empty
    // bytes field, so an empty header hash contributes an empty leaf - not a
    // `0A 00` that would hash to something else.
    let mut out = Vec::with_capacity(2 + value.len());
    if !value.is_empty() {
        put_bytes(&mut out, 1, value);
    }
    out
}

/// Alias of [`validator_set_hash`], kept for the name this module's first cut
/// used and for the callers that pinned it.
///
/// The original implementation was a Budlum-domain-separated digest. That was
/// the wrong artefact to pin: it could not be read off the chain, and it could
/// not be checked against the header's own `validators_hash`. A day of history
/// is the only reason the old name survives; both names now mean "the chain's
/// `ValidatorSet.Hash()`", and no stored registration exists that pinned the
/// old bytes.
#[must_use]
pub fn validator_set_commitment(validators: &[TendermintValidator]) -> [u8; 32] {
    validator_set_hash(validators)
}

/// One validator of the set the commit is verified against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TendermintValidator {
    /// The 20-byte address the commit refers to signers by.
    pub address: [u8; ADDRESS_LEN],
    /// The Ed25519 key that address is bound to.
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// Consensus voting power. Not a token amount: it is whatever the target
    /// chain's `MaxTotalVotingPower` arithmetic produced, and the threshold is
    /// computed over it as the target does.
    pub voting_power: u64,
}

/// One commit signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TendermintSignature {
    pub address: [u8; ADDRESS_LEN],
    /// The vote's own timestamp, seconds since the Unix epoch. Each validator
    /// stamps its own vote, so this is per-signature and part of the sign bytes.
    pub timestamp_seconds: i64,
    pub timestamp_nanos: u32,
    /// 64 bytes of Ed25519. Kept as a `Vec` so the decoder can refuse a wrong
    /// length explicitly rather than failing inside the deserializer.
    pub signature: Vec<u8>,
}

/// The wire shape of one Tendermint commit.
///
/// Everything the verification needs is carried: the header fields that are
/// signed, the validator set the signers are resolved against, and the
/// signatures themselves. In particular the *validator set travels with the
/// commit* rather than being looked up from "the latest set", because the set
/// is height-scoped in Tendermint and a commit must be checked against the set
/// for its own height.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TendermintCommitEvidence {
    /// The chain id, part of every sign byte.
    pub chain_id: String,
    pub height: u64,
    pub round: i64,
    /// The block hash the commit is over.
    pub block_hash: [u8; 32],
    pub parts_total: u32,
    /// The part-set hash. Signed, so it must be present and exact.
    pub parts_hash: [u8; 32],
    /// The header's version block (the `block` field of `Version`).
    pub version_block: u64,
    /// The parent block's id, as the header carries it.
    pub last_block_hash: [u8; 32],
    pub last_parts_total: u32,
    pub last_parts_hash: [u8; 32],
    /// The remaining header hashes. They are leaves of the header hash, so they
    /// are as authenticated as the block id itself.
    pub last_commit_hash: [u8; 32],
    pub data_hash: [u8; 32],
    /// The header's validator-set root, `ValidatorSet.Hash()`. Countersigned
    /// twice over: it is inside the header hash, and it is recomputed from
    /// `validators` in [`TendermintCommitEvidence::validate_shape`]'s caller.
    pub validators_hash: [u8; 32],
    pub next_validators_hash: [u8; 32],
    pub consensus_hash: [u8; 32],
    /// The application state root committed at this height. Inside the header
    /// hash, so this - and only this - is what the attestation may report.
    pub app_hash: [u8; 32],
    pub last_results_hash: [u8; 32],
    pub evidence_hash: [u8; 32],
    pub proposer_address: [u8; ADDRESS_LEN],
    /// The commit time in seconds since the Unix epoch, from the header. Used
    /// for the attestation's `finalized_at` and for staleness.
    pub commit_time: u64,
    /// The header time's sub-second part. Signed through the header hash, and
    /// carried because the hash covers it.
    pub commit_time_nanos: u32,
    pub validators: Vec<TendermintValidator>,
    pub signatures: Vec<TendermintSignature>,
}

/// Byte offsets inside an encoded commit, for admission probes.
///
/// `None` means the field is absent in this payload (an empty vector has no
/// first element) and a probe built on it would be a lie about what it tests.
///
/// Deliberately not `pub`: this is how [`TendermintFinalityAdapter::fault_probes`]
/// locates the bytes it corrupts, and nothing outside this module has any
/// business depending on the wire layout. A `pub` accessor would also be a
/// second, test-shaped description of the encoding that could drift from the
/// probes that actually use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FieldOffsets {
    /// Offset of the `validators` length prefix (u64).
    pub validators_len_at: usize,
    /// Offset of the first validator's `voting_power` (u64), when one exists.
    pub first_validator_power_at: Option<usize>,
    /// Offset of the `signatures` length prefix (u64).
    pub signatures_len_at: usize,
    /// Offset of the first signature's `address` (20 bytes), when one exists.
    pub first_signature_address_at: Option<usize>,
    /// Offset of the first signature's `signature` length prefix (u64).
    pub first_signature_len_at: Option<usize>,
}

impl TendermintCommitEvidence {
    /// Decodes a payload.
    ///
    /// # Errors
    ///
    /// [`AdapterError::Malformed`] for an over-long or non-decoding payload.
    /// The payload cap is checked first, so a length prefix cannot be used to
    /// ask the decoder itself for memory.
    pub fn decode(payload: &[u8]) -> Result<Self, AdapterError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(AdapterError::Malformed {
                offset: payload.len(),
                reason: format!(
                    "payload is {} bytes, above the {MAX_PAYLOAD_BYTES}-byte cap",
                    payload.len()
                ),
            });
        }
        use bincode::Options;
        let byte_limit = u64::try_from(payload.len()).unwrap_or(MAX_PAYLOAD_BYTES as u64);
        let decoded: Self = bincode::options()
            .with_fixint_encoding()
            .with_limit(byte_limit)
            .reject_trailing_bytes()
            .deserialize(payload)
            .map_err(|e| AdapterError::Malformed {
                offset: 0,
                reason: format!("payload does not decode: {e}"),
            })?;
        Ok(decoded)
    }

    /// Encodes. Used by callers that hold the parts and need the payload.
    ///
    /// # Errors
    ///
    /// A serialization failure, which for this type means the encoder's own
    /// limits were exceeded.
    pub fn encode(&self) -> Result<Vec<u8>, AdapterError> {
        bincode::serialize(self).map_err(|e| AdapterError::Malformed {
            offset: 0,
            reason: format!("payload does not encode: {e}"),
        })
    }

    /// Byte offsets of the fields an admission probe needs to reach.
    ///
    /// Admission proves an adapter refuses the faults its author thought of.
    /// The probes that matter for this adapter are the ones that keep a
    /// forged quorum from reaching the power sum: a duplicated signer, a
    /// zero-power validator, a duplicated set entry. All three live inside
    /// the bincode payload, so a probe needs the offset of the field it
    /// corrupts.
    ///
    /// The offsets are DERIVED, not typed in: this method walks the same
    /// header the encoder writes and stops at the field asked for, so a
    /// field added to the wire shape moves these with it instead of leaving
    /// a probe pointing at the middle of the wrong integer. No offset is
    /// returned when the field is absent (an empty set has no first entry),
    /// and the caller must then skip the probe rather than guess.
    #[must_use]
    fn field_offsets(&self) -> FieldOffsets {
        // The bincode layout, in declaration order. It is arithmetic rather than
        // a scheme because the probes it serves corrupt exactly one field each:
        // an offset that drifts by a byte still applies and still produces a
        // refusal - of something else - so `field_offsets_point_at_the_fields_they_name`
        // reads every offset back out of a real encoding. Adding a field to the
        // evidence means adding its width here *before* the fields below it stop
        // being where this says they are, and that test is what says so.
        let mut at = 8usize.saturating_add(self.chain_id.len()); // chain_id
        at += 8; // height
        at += 8; // round
        at += 32; // block_hash
        at += 4; // parts_total
        at += 32; // parts_hash
        at += 8; // version_block
        at += 32; // last_block_hash
        at += 4; // last_parts_total
        at += 32; // last_parts_hash
        at += 32; // last_commit_hash
        at += 32; // data_hash
        at += 32; // validators_hash
        at += 32; // next_validators_hash
        at += 32; // consensus_hash
        at += 32; // app_hash
        at += 32; // last_results_hash
        at += 32; // evidence_hash
        at += ADDRESS_LEN; // proposer_address
        at += 8; // commit_time
        at += 4; // commit_time_nanos
        let validators_len_at = at;
        at += 8; // validators length prefix
        let first_validator_at = at;
        // TendermintValidator: address (20) + public_key (32) + power (u64).
        let first_validator_power_at = first_validator_at + ADDRESS_LEN + PUBLIC_KEY_LEN;
        let validators_bytes_at = at.saturating_add(
            self.validators
                .len()
                .saturating_mul(ADDRESS_LEN + PUBLIC_KEY_LEN + 8),
        );
        let signatures_len_at = validators_bytes_at;
        let signatures_bytes_at = signatures_len_at + 8;
        // TendermintSignature: address (20) + seconds (i64) + nanos (u32) +
        // signature (u64 len + bytes). Only the first entry's offsets are
        // needed: no probe reaches past it.
        let first_signature_address_at =
            (!self.signatures.is_empty()).then_some(signatures_bytes_at);
        let first_signature_len_at = first_signature_address_at.map(|at| at + ADDRESS_LEN + 8 + 4);
        FieldOffsets {
            validators_len_at,
            first_validator_power_at: (!self.validators.is_empty())
                .then_some(first_validator_power_at),
            signatures_len_at,
            first_signature_address_at,
            first_signature_len_at,
        }
    }

    /// Shape checks, all of them independent of any signature.
    ///
    /// # Errors
    ///
    /// [`AdapterError::ConsensusRule`] naming the rule that failed.
    pub fn validate_shape(&self) -> Result<(), AdapterError> {
        if self.chain_id.is_empty() {
            return Err(rule("the commit carries an empty chain id"));
        }
        if self.height == 0 {
            return Err(rule("height 0 is not a committed height in Tendermint"));
        }
        if self.round < 0 {
            return Err(rule("a negative round is not a Tendermint round"));
        }
        if self.parts_total == 0 {
            return Err(rule(
                "a commit with a zero part-set header total cannot be the block's block id",
            ));
        }
        if self.block_hash.iter().all(|b| *b == 0) {
            return Err(rule("the commit's block hash is all zeroes"));
        }
        if self.validators.is_empty() {
            return Err(rule(
                "no validator set supplied, so no signature can be resolved to a key",
            ));
        }
        if self.validators.len() > MAX_VALIDATORS {
            return Err(rule(format!(
                "the validator set has {} entries, above the {MAX_VALIDATORS} cap",
                self.validators.len()
            )));
        }
        if self.signatures.is_empty() {
            return Err(rule("the commit carries no signatures"));
        }
        if self.signatures.len() > MAX_SIGNATURES {
            return Err(rule(format!(
                "the commit carries {} signatures, above the {MAX_SIGNATURES} cap",
                self.signatures.len()
            )));
        }
        let mut seen_validators: std::collections::BTreeSet<[u8; ADDRESS_LEN]> =
            std::collections::BTreeSet::new();
        let mut total_power = 0u128;
        // CometBFT protocol ceiling (`types.MaxTotalVotingPower = MaxInt64 / 8`).
        let max_total_voting_power = (i64::MAX as u128) / 8;
        for (index, validator) in self.validators.iter().enumerate() {
            if validator.voting_power == 0 {
                return Err(rule(format!(
                    "validator {} has zero voting power and cannot contribute to a quorum",
                    hex::encode(validator.address)
                )));
            }
            if validator.address != validator_address_of(&validator.public_key) {
                return Err(rule(format!(
                    "validator entry {index} carries address {} which is not SHA256 of its public key",
                    hex::encode(validator.address)
                )));
            }
            if !seen_validators.insert(validator.address) {
                return Err(rule(format!(
                    "validator {} appears twice in the set, which would let one key count twice",
                    hex::encode(validator.address)
                )));
            }
            total_power = total_power.saturating_add(u128::from(validator.voting_power));
            if total_power > max_total_voting_power {
                return Err(rule(format!(
                    "total voting power {total_power} exceeds CometBFT ceiling {max_total_voting_power}"
                )));
            }
        }
        // The set must be the one the header commits to. Deliberately checked
        // after the per-entry rules: an entry whose address is not its key, or a
        // doubled entry, is a more precise diagnosis than "the root disagrees",
        // and both are the same bug seen from two angles.
        if self.commit_time_nanos >= NANOS_PER_SECOND {
            return Err(rule(format!(
                "commit_time carries {} nanoseconds, which is not a timestamp",
                self.commit_time_nanos
            )));
        }
        // Hashed once: the block above used to be pasted twice, so every
        // commit hashed a set of up to `MAX_VALIDATORS` entries a second time
        // before a single signature was read.
        let set_hash = validator_set_hash(&self.validators);
        if set_hash != self.validators_hash {
            return Err(rule(format!(
                "the supplied validator set hashes to {} but the header's validator-set root is {}",
                hex::encode(set_hash),
                hex::encode(self.validators_hash)
            )));
        }
        let mut seen_signers: std::collections::BTreeSet<[u8; ADDRESS_LEN]> =
            std::collections::BTreeSet::new();
        for (index, signature) in self.signatures.iter().enumerate() {
            if signature.signature.len() != SIGNATURE_LEN {
                return Err(rule(format!(
                    "commit signature {index} is {} bytes, not the {SIGNATURE_LEN} bytes of Ed25519",
                    signature.signature.len()
                )));
            }
            if signature.timestamp_nanos >= NANOS_PER_SECOND {
                return Err(rule(format!(
                    "commit signature {index} carries {} nanoseconds, which is not a timestamp",
                    signature.timestamp_nanos
                )));
            }
            if !seen_signers.insert(signature.address) {
                return Err(rule(format!(
                    "validator {} signed twice; a duplicated signature must not add power twice",
                    hex::encode(signature.address)
                )));
            }
        }
        Ok(())
    }

    /// Total voting power of the supplied set.
    #[must_use]
    pub fn total_voting_power(&self) -> u128 {
        self.validators
            .iter()
            .map(|v| u128::from(v.voting_power))
            .sum()
    }

    /// The quorum this commit must reach: `2 * total / 3 + 1`, the same
    /// threshold `CometBFT` uses. Integer arithmetic, no float, no rounding
    /// direction to get wrong.
    #[must_use]
    pub fn quorum_threshold(&self) -> u128 {
        quorum_threshold(self.total_voting_power())
    }

    /// The block hash implied by the header fields, `Header.Hash()`.
    ///
    /// Fourteen leaves, RFC-6962, exactly as `CometBFT` builds it. Equal to the
    /// commit's `block_hash` means the header in this payload is the header the
    /// validators signed - which is what makes `app_hash` and `validators_hash`
    /// attestable at all.
    #[must_use]
    pub fn header_hash(&self) -> [u8; 32] {
        let mut version = Vec::new();
        put_scalar(&mut version, 1, self.version_block);

        let mut timestamp = Vec::new();
        put_scalar(&mut timestamp, 1, self.commit_time);
        put_scalar(&mut timestamp, 2, u64::from(self.commit_time_nanos));

        let mut last_part_set = Vec::new();
        put_scalar(&mut last_part_set, 1, u64::from(self.last_parts_total));
        put_bytes(&mut last_part_set, 2, &self.last_parts_hash);

        let mut last_block_id = Vec::new();
        put_bytes(&mut last_block_id, 1, &self.last_block_hash);
        put_bytes(&mut last_block_id, 2, &last_part_set);

        let leaves = vec![
            version,
            proto_string_value(&self.chain_id),
            proto_int64_value(self.height as i64),
            timestamp,
            last_block_id,
            proto_bytes_value(&self.last_commit_hash),
            proto_bytes_value(&self.data_hash),
            proto_bytes_value(&self.validators_hash),
            proto_bytes_value(&self.next_validators_hash),
            proto_bytes_value(&self.consensus_hash),
            proto_bytes_value(&self.app_hash),
            proto_bytes_value(&self.last_results_hash),
            proto_bytes_value(&self.evidence_hash),
            proto_bytes_value(&self.proposer_address),
        ];
        merkle_root(&leaves)
    }

    /// The canonical vote bytes for one signature: exactly what the validator
    /// signed, re-encoded from the header fields.
    #[must_use]
    pub fn canonical_vote_bytes(&self, signature: &TendermintSignature) -> Vec<u8> {
        vote_sign_bytes(
            &self.chain_id,
            self.height,
            self.round,
            &self.block_hash,
            self.parts_total,
            &self.parts_hash,
            (signature.timestamp_seconds, signature.timestamp_nanos),
        )
    }
}

/// `2 * total / 3 + 1`, in integer arithmetic.
#[must_use]
pub const fn quorum_threshold(total_voting_power: u128) -> u128 {
    crate::consensus::quorum_math::strict_two_thirds_threshold(total_voting_power)
}

/// `SHA256(public_key)[..20]`, the Tendermint validator address derivation.
///
/// Named `validator_address_of` so it does not share a bare identifier with the
/// tokenomics allocation helper: the dead-API gate counts names rather than
/// paths, and two same-named functions hide whichever of them is dead.
#[must_use]
pub fn validator_address_of(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; ADDRESS_LEN] {
    let digest = Sha256::digest(public_key);
    let mut address = [0u8; ADDRESS_LEN];
    for (dst, src) in address.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    address
}

/// Maximum RFC-6962 Merkle branch depth accepted for `CometBFT` header proofs.
const MAX_RFC6962_DEPTH: usize = 32;
/// `CometBFT` `Header` field index of `next_validators_hash` (0-based across 14 fields).
pub const COMETBFT_HEADER_NEXT_VALIDATORS_INDEX: usize = 8;
/// `CometBFT` `Header` field index of `app_hash` (0-based across 14 fields).
pub const COMETBFT_HEADER_APP_HASH_INDEX: usize = 10;
/// Total canonical leaf count of a `CometBFT` `Header` RFC-6962 Merkle tree.
pub const COMETBFT_HEADER_TOTAL_LEAVES: usize = 14;

/// RFC-6962 binary Merkle inclusion proof used by `CometBFT` `Header.Hash()` and IBC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rfc6962Proof {
    /// Zero-based leaf position inside the tree.
    pub index: usize,
    /// Total number of leaves committed in the tree.
    pub total: usize,
    /// Sibling ("aunt") hashes ordered from leaf level to root.
    pub aunts: Vec<[u8; 32]>,
}

fn rfc6962_leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn rfc6962_inner_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Largest power of two strictly less than `n` (for `n >= 2`), matching
/// `CometBFT` `crypto/merkle::getSplitPoint`.
const fn rfc6962_split_point(n: usize) -> usize {
    let bitlen = (usize::BITS - n.leading_zeros()) as usize;
    let k = 1usize << (bitlen - 1);
    if k == n {
        k >> 1
    } else {
        k
    }
}

fn rfc6962_root_from_aunts(
    index: usize,
    total: usize,
    leaf_hash: [u8; 32],
    aunts: &[[u8; 32]],
) -> Option<[u8; 32]> {
    if total == 0 || index >= total || aunts.len() > MAX_RFC6962_DEPTH {
        return None;
    }
    if total == 1 {
        return aunts.is_empty().then_some(leaf_hash);
    }
    let (&top_aunt, sub_aunts) = aunts.split_last()?;
    let k = rfc6962_split_point(total);
    if index < k {
        let left = rfc6962_root_from_aunts(index, k, leaf_hash, sub_aunts)?;
        Some(rfc6962_inner_hash(&left, &top_aunt))
    } else {
        let right = rfc6962_root_from_aunts(index - k, total - k, leaf_hash, sub_aunts)?;
        Some(rfc6962_inner_hash(&top_aunt, &right))
    }
}

/// Verify an RFC-6962 inclusion proof for `leaf` against `expected_root`.
///
/// Proves `CometBFT` header fields (such as `AppHash` or `NextValidatorsHash`)
/// inside the validator-signed `block_hash`.
/// WIRING: Tendermint/IBC header-field verification consumed by [`verify_skipping_commit`].
#[must_use]
pub fn verify_rfc6962_inclusion(
    leaf: &[u8],
    proof: &Rfc6962Proof,
    expected_root: &[u8; 32],
) -> bool {
    if *expected_root == [0u8; 32] {
        return false;
    }
    let Some(computed) = rfc6962_root_from_aunts(
        proof.index,
        proof.total,
        rfc6962_leaf_hash(leaf),
        &proof.aunts,
    ) else {
        return false;
    };
    bool::from(subtle::ConstantTimeEq::ct_eq(
        computed.as_slice(),
        expected_root.as_slice(),
    ))
}

/// Maximum single-step height jump permitted from a trusted anchor.
///
/// Spans above `MAX_HEIGHT_DRIFT` require multi-step ICS-07 bisection.
/// WIRING: enforced by [`verify_skipping_commit`], [`TendermintFinalityAdapter`],
/// [`TendermintLightClient`], and `settlement::shared_security`.
pub const MAX_HEIGHT_DRIFT: u64 = 100_000;

/// Maximum intermediate commits in one [`TendermintLightClient::verify_bisection`] call.
///
/// WIRING: enforced by [`TendermintLightClient::verify_bisection`].
pub const MAX_BISECTION_STEPS: usize = 32;

/// Maximum finalized consensus states retained by [`TendermintLightClient`].
const MAX_STORED_CONSENSUS_STATES: usize = 256;

/// Whether a commit's height is inside the backward era floor of a pinned anchor.
///
/// Forward is unbounded at the raw anchor floor (while ICS-07 light-client and
/// era-pinned transitions additionally enforce strict forward drift bounds via
/// `height_within_forward_drift`); backward is bounded by [`MAX_HEIGHT_DRIFT`].
/// WIRING: pinned-era drift guard consumed by [`TendermintFinalityAdapter::verify`] and intake callers.
#[must_use]
pub const fn height_within_pinned_era(pinned_height: u64, height: u64) -> bool {
    height.saturating_add(MAX_HEIGHT_DRIFT) >= pinned_height
}

/// Check whether `target_height` strictly advances within `1..=max_drift` past `reference_height`.
#[must_use]
const fn height_within_forward_drift(
    reference_height: u64,
    target_height: u64,
    max_drift: u64,
) -> bool {
    match target_height.checked_sub(reference_height) {
        Some(delta) => delta >= 1 && delta <= max_drift,
        None => false,
    }
}

/// Verify an RFC-6962 inclusion proof for a `CometBFT` `BytesValue`-wrapped header field.
fn verify_header_bytes_inclusion(
    field_bytes: &[u8],
    expected_index: usize,
    proof: &Rfc6962Proof,
    expected_block_hash: &[u8; 32],
) -> bool {
    if proof.index != expected_index || proof.total != COMETBFT_HEADER_TOTAL_LEAVES {
        return false;
    }
    let wrapped = proto_bytes_value(field_bytes);
    verify_rfc6962_inclusion(&wrapped, proof, expected_block_hash)
}

/// IBC ICS-07 `CometBFT` light-client trust and unbonding parameters.
///
/// Enforces the fundamental `CometBFT` fork-accountability inequality
/// `0 < trusting_period_secs < unbonding_period_secs` so any `> 1/3` Byzantine
/// coalition signing a lunatic or equivocating header remains bonded and
/// slashable throughout the trusting window.
///
/// WIRING: validated by [`TendermintLightClient`], [`verify_tendermint_misbehaviour`],
/// and `settlement::shared_security::execute_tendermint_misbehaviour_slash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TendermintLightParams {
    /// Maximum age (seconds) of a trusted header before expiry.
    pub trusting_period_secs: u64,
    /// Staking unbonding period (seconds) of the target `CometBFT` chain.
    pub unbonding_period_secs: u64,
    /// Maximum seconds a header's BFT time may lead the verifier's clock.
    pub max_clock_drift_secs: u64,
    /// Maximum single-step height leap before bisection is mandatory.
    pub max_height_drift: u64,
}

impl TendermintLightParams {
    /// Construct canonical Cosmos Hub / ICS-07 parameters (`trusting = 2/3 * unbonding`).
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::ConsensusRule`] if `unbonding_period_secs < 3`.
    pub fn standard_for_unbonding(unbonding_period_secs: u64) -> Result<Self, AdapterError> {
        let trusting_period_secs = unbonding_period_secs.saturating_div(3).saturating_mul(2);
        let params = Self {
            trusting_period_secs,
            unbonding_period_secs,
            max_clock_drift_secs: MAX_FUTURE_SECONDS,
            max_height_drift: MAX_HEIGHT_DRIFT,
        };
        params.validate()?;
        Ok(params)
    }

    /// Enforce `0 < trusting_period < unbonding_period` and bounded drift.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::ConsensusRule`] on any invalid parameter.
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.trusting_period_secs == 0 {
            return Err(rule("ICS-07 trusting_period_secs must be positive"));
        }
        if self.trusting_period_secs >= self.unbonding_period_secs {
            return Err(rule(format!(
                "ICS-07 trusting_period_secs ({}) must be strictly less than unbonding_period_secs ({})",
                self.trusting_period_secs, self.unbonding_period_secs
            )));
        }
        if self.max_height_drift == 0 || self.max_height_drift > MAX_HEIGHT_DRIFT {
            return Err(rule(format!(
                "ICS-07 max_height_drift ({}) is outside 1..={MAX_HEIGHT_DRIFT}",
                self.max_height_drift
            )));
        }
        if self.max_clock_drift_secs > 24 * 60 * 60 {
            return Err(rule("ICS-07 max_clock_drift_secs exceeds 24 hours"));
        }
        Ok(())
    }
}

/// Pinned-era trust anchor on [`TendermintFinalityAdapter`].
///
/// Prevents a retired committee whose unbonding window elapsed long ago from
/// finalizing arbitrary future heights under a static validator-set pin.
/// WIRING: attached via [`TendermintFinalityAdapter::with_trusted_era`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TendermintEraAnchor {
    /// Block height at which the validator set was pinned.
    pub pinned_height: u64,
    /// Block BFT Unix timestamp (seconds) at `pinned_height`.
    pub pinned_time_secs: u64,
    /// Validated ICS-07 trusting, unbonding, and height-drift limits.
    pub params: TendermintLightParams,
}

/// Trusted light-client checkpoint for `CometBFT`/IBC skipping verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedTendermintState {
    pub chain_id: String,
    pub height: u64,
    pub time_secs: u64,
    pub trusting_period_secs: u64,
    pub validators: Vec<TendermintValidator>,
    pub next_validators_hash: [u8; 32],
}

/// Verified state produced by advancing a [`TrustedTendermintState`] to a newer commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTendermintSkip {
    pub height: u64,
    pub block_hash: [u8; 32],
    pub app_hash: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub next_validators_hash: Option<[u8; 32]>,
    pub median_time_secs: u64,
    pub trusted_overlap_power: u128,
    pub target_signed_power: u128,
}

/// Verified internal commit summary shared by skipping, bisection, and misbehaviour.
struct CheckedCommit<'a> {
    set_hash: [u8; 32],
    median_ts: u64,
    target_signed: u128,
    trusted_overlap: u128,
    target_signers: std::collections::BTreeMap<[u8; ADDRESS_LEN], &'a TendermintValidator>,
    trusted_signers: Vec<TendermintValidator>,
}

fn build_trusted_validator_map(
    trusted: &TrustedTendermintState,
) -> Result<
    (
        std::collections::BTreeMap<[u8; ADDRESS_LEN], TendermintValidator>,
        u128,
    ),
    AdapterError,
> {
    if trusted.validators.is_empty() || trusted.validators.len() > MAX_VALIDATORS {
        return Err(rule("trusted validator set size outside valid bounds"));
    }
    let mut map = std::collections::BTreeMap::new();
    let mut total = 0u128;
    for v in &trusted.validators {
        if v.voting_power == 0 || v.address != validator_address_of(&v.public_key) {
            return Err(rule("trusted validator entry invalid or zero power"));
        }
        if map.insert(v.address, *v).is_some() {
            return Err(rule("duplicate validator in trusted Tendermint state"));
        }
        total = total.saturating_add(u128::from(v.voting_power));
    }
    Ok((map, total))
}

/// Verify a `CometBFT` commit's 14-leaf `Header.Hash()`, target `2/3 + 1`
/// quorum, BFT vote-time median, and trusted-validator overlap.
fn verify_commit_against_trusted_map<'a>(
    expected_chain_id: &str,
    trusted_map: &std::collections::BTreeMap<[u8; ADDRESS_LEN], TendermintValidator>,
    commit: &'a TendermintCommitEvidence,
    max_clock_drift_secs: u64,
    now_secs: u64,
) -> Result<CheckedCommit<'a>, AdapterError> {
    commit.validate_shape()?;
    if expected_chain_id.is_empty() || commit.chain_id != expected_chain_id {
        return Err(rule(
            "target commit chain_id mismatches trusted light-client state",
        ));
    }
    // Bind EVERY header field (`validators_hash`, `next_validators_hash`,
    // `app_hash`, `commit_time`, `height`) to the signed `block_hash` before
    // accepting a single vote: prevents substituting a Sybil validator set or
    // forged `app_hash` next to genuine round-0 precommit signatures.
    let recomputed_block_hash = commit.header_hash();
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        recomputed_block_hash.as_slice(),
        commit.block_hash.as_slice(),
    )) {
        return Err(rule(
            "target commit header_hash disagrees with signed block_hash",
        ));
    }
    let set_hash = validator_set_hash(&commit.validators);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        set_hash.as_slice(),
        commit.validators_hash.as_slice(),
    )) {
        return Err(rule(
            "target commit validator set disagrees with signed header validators_hash",
        ));
    }

    let target_map: std::collections::BTreeMap<[u8; ADDRESS_LEN], &'a TendermintValidator> =
        commit.validators.iter().map(|v| (v.address, v)).collect();
    let target_total = commit.total_voting_power();
    let target_required = quorum_threshold(target_total);

    let mut target_signed = 0u128;
    let mut trusted_overlap = 0u128;
    let mut signed_times: Vec<(u64, u128)> = Vec::with_capacity(commit.signatures.len());
    let mut target_signers = std::collections::BTreeMap::new();
    let mut trusted_signers = Vec::new();

    for sig in &commit.signatures {
        // Every commit signature must belong to the header's own validator set.
        let tv = target_map
            .get(&sig.address)
            .copied()
            .ok_or_else(|| rule("precommit signer is not a member of target validator set"))?;
        let vote_ts = u64::try_from(sig.timestamp_seconds)
            .map_err(|_| rule("precommit carries negative timestamp"))?;
        let sign_bytes = commit.canonical_vote_bytes(sig);
        verify_signature(&sign_bytes, &sig.signature, &tv.public_key).map_err(|_| {
            AdapterError::Crypto {
                what: "invalid Ed25519 precommit signature in target set".into(),
            }
        })?;
        let p = u128::from(tv.voting_power);
        target_signed = target_signed.saturating_add(p);
        signed_times.push((vote_ts, p));
        target_signers.insert(tv.address, tv);

        if let Some(old_v) = trusted_map.get(&sig.address) {
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                tv.public_key.as_slice(),
                old_v.public_key.as_slice(),
            )) {
                return Err(rule("validator address collided with distinct public key"));
            }
            trusted_overlap = trusted_overlap.saturating_add(u128::from(old_v.voting_power));
            trusted_signers.push(*old_v);
        }
    }

    if target_signed < target_required {
        return Err(rule(format!(
            "target signed power {target_signed}/{target_total} below 2/3+1 quorum {target_required}"
        )));
    }

    signed_times.sort_by_key(|(ts, _)| *ts);
    let half = target_signed / 2;
    let mut acc = 0u128;
    let mut median_ts = commit.commit_time;
    for (ts, power) in &signed_times {
        acc = acc.saturating_add(*power);
        if acc > half {
            median_ts = *ts;
            break;
        }
    }
    if commit.commit_time.abs_diff(median_ts) > MAX_COMMIT_TIME_SKEW_SECONDS {
        return Err(rule(
            "target commit_time diverges from signed precommit median",
        ));
    }
    if commit.commit_time > now_secs.saturating_add(max_clock_drift_secs)
        || median_ts > now_secs.saturating_add(max_clock_drift_secs)
    {
        return Err(rule(
            "target commit BFT time exceeds future clock drift bound",
        ));
    }

    Ok(CheckedCommit {
        set_hash,
        median_ts,
        target_signed,
        trusted_overlap,
        target_signers,
        trusted_signers,
    })
}

fn verify_skipping_commit_bounded(
    trusted: &TrustedTendermintState,
    target: &TendermintCommitEvidence,
    app_hash_proof: Option<&Rfc6962Proof>,
    next_validators: Option<([u8; 32], &Rfc6962Proof)>,
    now_secs: u64,
    max_clock_drift_secs: u64,
    max_height_drift: u64,
) -> Result<VerifiedTendermintSkip, AdapterError> {
    if trusted.trusting_period_secs == 0 {
        return Err(rule(
            "trusted light-client state carries zero trusting_period_secs",
        ));
    }
    if now_secs.saturating_sub(trusted.time_secs) >= trusted.trusting_period_secs {
        return Err(AdapterError::Stale {
            age: now_secs.saturating_sub(trusted.time_secs),
            max_age: trusted.trusting_period_secs,
        });
    }
    if !height_within_forward_drift(trusted.height, target.height, max_height_drift) {
        return Err(rule(format!(
            "target commit height {} outside trusted era ({}..={})",
            target.height,
            trusted.height.saturating_add(1),
            trusted.height.saturating_add(max_height_drift)
        )));
    }
    let (trusted_map, trusted_total) = build_trusted_validator_map(trusted)?;
    let checked = verify_commit_against_trusted_map(
        &trusted.chain_id,
        &trusted_map,
        target,
        max_clock_drift_secs,
        now_secs,
    )?;

    // Sequential ICS-07 check: at `trusted.height + 1`, if the trusted header
    // committed a non-zero `next_validators_hash`, the target validator set
    // MUST equal it (a mismatch is a lunatic header and MUST NOT fall through
    // to `> 1/3` overlap). Matching accepts even 100% validator turnover.
    let is_adjacent = Some(target.height) == trusted.height.checked_add(1);
    let is_committed_adjacent = if is_adjacent && trusted.next_validators_hash != [0u8; 32] {
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            checked.set_hash.as_slice(),
            trusted.next_validators_hash.as_slice(),
        )) {
            return Err(rule(
                "adjacent commit validators_hash contradicts trusted next_validators_hash (lunatic header)",
            ));
        }
        true
    } else {
        false
    };

    if !is_committed_adjacent
        && !crate::consensus::quorum_math::exceeds_one_third(checked.trusted_overlap, trusted_total)
    {
        return Err(rule(format!(
            "skipping trust level failed: trusted overlap {}/{trusted_total} does not exceed 1/3",
            checked.trusted_overlap
        )));
    }

    if target.commit_time <= trusted.time_secs || checked.median_ts <= trusted.time_secs {
        return Err(rule(
            "target commit BFT time does not strictly advance past trusted time",
        ));
    }

    // `header_hash() == block_hash` already binds `target.app_hash` at leaf 10;
    // when an explicit RFC-6962 opening is also provided, verify it matches the
    // canonical `google.protobuf.BytesValue(app_hash)` leaf.
    if let Some(proof) = app_hash_proof {
        if !verify_header_bytes_inclusion(
            &target.app_hash,
            COMETBFT_HEADER_APP_HASH_INDEX,
            proof,
            &target.block_hash,
        ) {
            return Err(rule(
                "RFC-6962 proof fails to bind app_hash into signed CometBFT block_hash",
            ));
        }
    }

    let verified_next = if let Some((next_hash, proof)) = next_validators {
        if next_hash == [0u8; 32]
            || !bool::from(subtle::ConstantTimeEq::ct_eq(
                next_hash.as_slice(),
                target.next_validators_hash.as_slice(),
            ))
            || !verify_header_bytes_inclusion(
                &next_hash,
                COMETBFT_HEADER_NEXT_VALIDATORS_INDEX,
                proof,
                &target.block_hash,
            )
        {
            return Err(rule(
                "RFC-6962 proof fails to bind next_validators_hash into signed block_hash",
            ));
        }
        Some(next_hash)
    } else if target.next_validators_hash != [0u8; 32] {
        Some(target.next_validators_hash)
    } else {
        None
    };

    Ok(VerifiedTendermintSkip {
        height: target.height,
        block_hash: target.block_hash,
        app_hash: target.app_hash,
        validator_set_hash: checked.set_hash,
        next_validators_hash: verified_next,
        median_time_secs: checked.median_ts,
        trusted_overlap_power: checked.trusted_overlap,
        target_signed_power: checked.target_signed,
    })
}

/// Verify a `CometBFT`/IBC light-client transition from `trusted` to `target`
/// under the Amintoosi-Buchman-Kwon skipping theorem and bounded single-step height drift.
///
/// Enforces full 14-leaf `Header.Hash() == block_hash`, `validators_hash`
/// agreement, strict adjacent `next_validators_hash` equality, `> 1/3` trusted
/// voting-power overlap + `>= 2/3 + 1` target quorum on non-adjacent skips,
/// unexpired `trusting_period_secs`, strict BFT time advance, and optional
/// RFC-6962 openings over canonical `BytesValue` header leaves.
///
/// # Errors
///
/// Returns [`AdapterError`] if any header, signature, quorum, overlap, height
/// drift, trusting period, BFT time, or RFC-6962 proof check fails.
///
/// WIRING: consumed by `IntakeState::rotate_tendermint_anchor`,
/// `IntakeState::rotate_tendermint_anchor_bisection` (through
/// [`TendermintLightClient::verify_bisection`]) and [`TendermintLightClient`].
pub fn verify_skipping_commit(
    trusted: &TrustedTendermintState,
    target: &TendermintCommitEvidence,
    app_hash_proof: Option<&Rfc6962Proof>,
    next_validators: Option<([u8; 32], &Rfc6962Proof)>,
    now_secs: u64,
) -> Result<VerifiedTendermintSkip, AdapterError> {
    verify_skipping_commit_bounded(
        trusted,
        target,
        app_hash_proof,
        next_validators,
        now_secs,
        MAX_FUTURE_SECONDS,
        MAX_HEIGHT_DRIFT,
    )
}

/// Classification of accountable IBC ICS-07 `CometBFT` consensus misbehaviour.
///
/// WIRING: carried inside [`VerifiedTendermintMisbehaviour`] to freeze
/// [`TendermintLightClient`] and slash culpable restaked operators in shared security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TendermintMisbehaviourKind {
    /// Two valid commits at the same height signing distinct `block_hash`es.
    DoubleSignEquivocation,
    /// Two valid commits with `h1.height < h2.height` and `h1.time >= h2.time`.
    BftTimeViolation,
    /// Commit at `trusted.height + 1` with `> 1/3` trusted signatures whose
    /// `validators_hash` contradicts `trusted.next_validators_hash`.
    LunaticHeader,
}

/// IBC ICS-07 `Misbehaviour` evidence packet submitted to freeze a light client
/// and slash culpable restaked `CometBFT` operators.
///
/// For [`TendermintMisbehaviourKind::DoubleSignEquivocation`] and
/// [`TendermintMisbehaviourKind::BftTimeViolation`], both `header_1` and
/// `header_2` are supplied; for [`TendermintMisbehaviourKind::LunaticHeader`],
/// `header_2` may be `None`.
///
/// WIRING: verified by [`verify_tendermint_misbehaviour`],
/// [`TendermintLightClient::submit_misbehaviour`], and
/// `settlement::shared_security::execute_tendermint_misbehaviour_slash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TendermintMisbehaviour {
    /// First conflicting (or lunatic) signed `CometBFT` header and commit.
    pub header_1: TendermintCommitEvidence,
    /// Second conflicting signed `CometBFT` header and commit (absent for single-header lunatic proof).
    pub header_2: Option<TendermintCommitEvidence>,
}

/// Cryptographically verified ICS-07 misbehaviour verdict with deduplicated
/// culpable validator list for on-chain shared-security slashing.
///
/// WIRING: returned by [`verify_tendermint_misbehaviour`] and consumed by
/// `settlement::shared_security::execute_tendermint_misbehaviour_slash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTendermintMisbehaviour {
    /// Target `CometBFT` chain identifier.
    pub chain_id: String,
    /// Proven class of consensus fault.
    pub kind: TendermintMisbehaviourKind,
    /// Height of the trusted checkpoint anchoring verification.
    pub trusted_height: u64,
    /// Height of `header_1`.
    pub header_1_height: u64,
    /// Height of `header_2` (equals `header_1_height` for single-header lunatic fault).
    pub header_2_height: u64,
    /// Deduplicated validators proven to have co-signed the fault (sorted by address).
    pub culprits: Vec<TendermintValidator>,
    /// Total trusted-set voting power held by `culprits`.
    pub culprit_trusted_power: u128,
    /// Deterministic replay-protection digest binding the fault and culprits.
    pub evidence_id: [u8; 32],
}

fn check_trust_for_misbehaviour(
    trusted: &TrustedTendermintState,
    trusted_total: u128,
    commit: &TendermintCommitEvidence,
    checked: &CheckedCommit<'_>,
) -> Result<(), AdapterError> {
    let is_committed_adjacent = Some(commit.height) == trusted.height.checked_add(1)
        && trusted.next_validators_hash != [0u8; 32]
        && bool::from(subtle::ConstantTimeEq::ct_eq(
            checked.set_hash.as_slice(),
            trusted.next_validators_hash.as_slice(),
        ));
    if !is_committed_adjacent
        && !crate::consensus::quorum_math::exceeds_one_third(checked.trusted_overlap, trusted_total)
    {
        return Err(rule(
            "misbehaviour header lacks > 1/3 trusted voting-power backing",
        ));
    }
    Ok(())
}

fn misbehaviour_evidence_id(
    chain_id: &str,
    kind: TendermintMisbehaviourKind,
    trusted_height: u64,
    h1: &TendermintCommitEvidence,
    h2_meta: (u64, [u8; 32]),
    culprits: &[TendermintValidator],
) -> [u8; 32] {
    let kind_byte = match kind {
        TendermintMisbehaviourKind::DoubleSignEquivocation => 1u8,
        TendermintMisbehaviourKind::BftTimeViolation => 2u8,
        TendermintMisbehaviourKind::LunaticHeader => 3u8,
    };
    let mut hasher = Sha256::new();
    hasher.update(b"budlum/tendermint/ics07-misbehaviour/v1");
    let cid = chain_id.as_bytes();
    hasher.update(u32::try_from(cid.len()).unwrap_or(u32::MAX).to_le_bytes());
    hasher.update(cid);
    hasher.update([kind_byte]);
    hasher.update(trusted_height.to_le_bytes());
    hasher.update(h1.height.to_le_bytes());
    hasher.update(32u32.to_le_bytes());
    hasher.update(h1.block_hash);
    hasher.update(h2_meta.0.to_le_bytes());
    hasher.update(32u32.to_le_bytes());
    hasher.update(h2_meta.1);
    hasher.update(
        u32::try_from(culprits.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for v in culprits {
        hasher.update(u32::try_from(ADDRESS_LEN).unwrap_or(u32::MAX).to_le_bytes());
        hasher.update(v.address);
        hasher.update(
            u32::try_from(PUBLIC_KEY_LEN)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        hasher.update(v.public_key);
        hasher.update(v.voting_power.to_le_bytes());
    }
    hasher.finalize().into()
}

/// What a pinned validator set lets a caller claim about misbehaviour. The
/// pin names a chain and a set, no header: the height, the time and the next
/// set in `trusted` are the caller's word. So the next set is dropped, which
/// leaves both headers to be backed by more than a third of the pinned set,
/// and a claim that rests on it alone is refused.
///
/// The caller compares the chain id and the set in `trusted` with its pin.
///
/// # Errors
///
/// Refuses a single-header claim, and headers from before the trusted time or
/// from outside the trusting window.
pub(crate) fn trust_from_pin(
    trusted: &TrustedTendermintState,
    params: &TendermintLightParams,
    evidence: &TendermintMisbehaviour,
    now_secs: u64,
) -> Result<TrustedTendermintState, AdapterError> {
    let Some(header_2) = evidence.header_2.as_ref() else {
        return Err(rule(
            "a single-header Tendermint lunatic claim needs an authenticated parent commit: \
             supply two conflicting commits",
        ));
    };
    let trusting = trusted
        .trusting_period_secs
        .min(params.trusting_period_secs)
        .min(crate::cross_domain::external::IntakeState::MAX_TENDERMINT_TRUSTING_PERIOD_SECS);
    if trusting == 0 {
        return Err(rule("Tendermint trusting period must be positive"));
    }
    let earliest = evidence.header_1.commit_time.min(header_2.commit_time);
    if trusted.time_secs > earliest {
        return Err(rule(
            "trusted Tendermint state cannot postdate the misbehaviour it judges",
        ));
    }
    if now_secs.saturating_sub(earliest) >= trusting {
        return Err(rule(
            "Tendermint misbehaviour is older than the trusting window",
        ));
    }
    let mut pinned = trusted.clone();
    pinned.next_validators_hash = [0u8; 32];
    Ok(pinned)
}

/// Verify an IBC ICS-07 [`TendermintMisbehaviour`] proof against an unexpired
/// [`TrustedTendermintState`] and validated [`TendermintLightParams`].
///
/// Extracts exact culpable validators without ever blaming innocent validators:
/// - **Double-sign equivocation** (`h1.height == h2.height`, `h1.block_hash !=
///   h2.block_hash`): culprits are the exact intersection of validators that
///   signed BOTH conflicting headers with matching Ed25519 keys.
/// - **BFT time violation** (`h1.height < h2.height`, `h1.time >= h2.time`):
///   culprits are the exact intersection of validators that signed BOTH
///   time-violating commits.
/// - **Lunatic header** (`h1.height == trusted.height + 1`,
///   `h1.validators_hash != trusted.next_validators_hash` with `> 1/3` trusted
///   voting power): culprits are the exact trusted validators that signed the
///   invalid validator-set transition.
///
/// # Errors
///
/// Returns [`AdapterError`] if `params` violate `trusting_period < unbonding_period`,
/// the trusted state has expired, any commit fails signature/quorum/header-hash
/// checks, no consensus violation exists, or the culprit intersection is empty.
///
/// WIRING: consumed by [`TendermintLightClient::submit_misbehaviour`] and
/// `settlement::shared_security::execute_tendermint_misbehaviour_slash`.
pub fn verify_tendermint_misbehaviour(
    trusted: &TrustedTendermintState,
    params: &TendermintLightParams,
    evidence: &TendermintMisbehaviour,
    now_secs: u64,
) -> Result<VerifiedTendermintMisbehaviour, AdapterError> {
    params.validate()?;
    let effective_trusting = trusted
        .trusting_period_secs
        .min(params.trusting_period_secs);
    if effective_trusting == 0 || effective_trusting >= params.unbonding_period_secs {
        return Err(rule(
            "trusted state trusting_period violates ICS-07 unbonding bound",
        ));
    }
    if now_secs.saturating_sub(trusted.time_secs) >= effective_trusting {
        return Err(AdapterError::Stale {
            age: now_secs.saturating_sub(trusted.time_secs),
            max_age: effective_trusting,
        });
    }
    let (trusted_map, trusted_total) = build_trusted_validator_map(trusted)?;

    let h1 = &evidence.header_1;
    if !height_within_forward_drift(trusted.height, h1.height, params.max_height_drift) {
        return Err(rule("misbehaviour header_1 height outside trusted era"));
    }
    let c1 = verify_commit_against_trusted_map(
        &trusted.chain_id,
        &trusted_map,
        h1,
        params.max_clock_drift_secs,
        now_secs,
    )?;

    let Some(h2) = evidence.header_2.as_ref() else {
        // Single-header lunatic fault at `trusted.height + 1`.
        if Some(h1.height) != trusted.height.checked_add(1)
            || trusted.next_validators_hash == [0u8; 32]
        {
            return Err(rule(
                "single-header lunatic misbehaviour requires height == trusted.height + 1 and non-zero trusted.next_validators_hash",
            ));
        }
        if bool::from(subtle::ConstantTimeEq::ct_eq(
            c1.set_hash.as_slice(),
            trusted.next_validators_hash.as_slice(),
        )) {
            return Err(rule(
                "header matches trusted next_validators_hash and is not lunatic",
            ));
        }
        if !crate::consensus::quorum_math::exceeds_one_third(c1.trusted_overlap, trusted_total) {
            return Err(rule(
                "lunatic header lacks > 1/3 trusted voting-power signatures",
            ));
        }
        let mut culprits = c1.trusted_signers;
        culprits.sort_by_key(|v| v.address);
        if culprits.is_empty() {
            return Err(rule("lunatic header carries no culpable trusted signers"));
        }
        let evidence_id = misbehaviour_evidence_id(
            &trusted.chain_id,
            TendermintMisbehaviourKind::LunaticHeader,
            trusted.height,
            h1,
            (h1.height, h1.block_hash),
            &culprits,
        );
        return Ok(VerifiedTendermintMisbehaviour {
            chain_id: trusted.chain_id.clone(),
            kind: TendermintMisbehaviourKind::LunaticHeader,
            trusted_height: trusted.height,
            header_1_height: h1.height,
            header_2_height: h1.height,
            culprits,
            culprit_trusted_power: c1.trusted_overlap,
            evidence_id,
        });
    };

    if !height_within_forward_drift(trusted.height, h2.height, params.max_height_drift) {
        return Err(rule("misbehaviour header_2 height outside trusted era"));
    }
    let c2 = verify_commit_against_trusted_map(
        &trusted.chain_id,
        &trusted_map,
        h2,
        params.max_clock_drift_secs,
        now_secs,
    )?;
    check_trust_for_misbehaviour(trusted, trusted_total, h1, &c1)?;
    check_trust_for_misbehaviour(trusted, trusted_total, h2, &c2)?;

    // Canonicalize order (`low` has height <= `high`).
    let (low_h, low_c, high_h, high_c) = if h1.height <= h2.height {
        (h1, &c1, h2, &c2)
    } else {
        (h2, &c2, h1, &c1)
    };

    let kind = if low_h.height == high_h.height {
        if bool::from(subtle::ConstantTimeEq::ct_eq(
            low_h.block_hash.as_slice(),
            high_h.block_hash.as_slice(),
        )) {
            return Err(rule(
                "same-height misbehaviour headers sign the identical block_hash",
            ));
        }
        TendermintMisbehaviourKind::DoubleSignEquivocation
    } else if (low_h.commit_time, low_h.commit_time_nanos)
        >= (high_h.commit_time, high_h.commit_time_nanos)
    {
        // The signed header times, to the nanosecond. Blocks of an honest
        // chain may share a second, and the median of the votes depends on
        // which signatures the submitter leaves out.
        TendermintMisbehaviourKind::BftTimeViolation
    } else {
        return Err(rule(
            "ordered headers respect BFT time monotonicity and show no misbehaviour",
        ));
    };

    // Exact double-signer intersection: only validators that cryptographically
    // signed BOTH conflicting commits are marked culpable.
    let mut culprits = Vec::new();
    let mut culprit_trusted_power = 0u128;
    for (addr, v1) in &low_c.target_signers {
        if let Some(v2) = high_c.target_signers.get(addr) {
            if bool::from(subtle::ConstantTimeEq::ct_eq(
                v1.public_key.as_slice(),
                v2.public_key.as_slice(),
            )) {
                culprits.push(**v1);
                if let Some(tv) = trusted_map.get(addr) {
                    culprit_trusted_power =
                        culprit_trusted_power.saturating_add(u128::from(tv.voting_power));
                }
            }
        }
    }
    if culprits.is_empty() {
        return Err(rule(
            "conflicting commits share no attributable overlapping double-signers",
        ));
    }
    // Canonicalize evidence_id order on equal heights by smaller block_hash so
    // swapping `(h1, h2)` never produces a distinct replay identifier.
    let (first_h, second_h) =
        if low_h.height == high_h.height && high_h.block_hash < low_h.block_hash {
            (high_h, low_h)
        } else {
            (low_h, high_h)
        };
    let evidence_id = misbehaviour_evidence_id(
        &trusted.chain_id,
        kind,
        trusted.height,
        first_h,
        (second_h.height, second_h.block_hash),
        &culprits,
    );

    Ok(VerifiedTendermintMisbehaviour {
        chain_id: trusted.chain_id.clone(),
        kind,
        trusted_height: trusted.height,
        header_1_height: first_h.height,
        header_2_height: second_h.height,
        culprits,
        culprit_trusted_power,
        evidence_id,
    })
}

/// Finalized per-height `CometBFT` consensus root recorded by [`TendermintLightClient`].
///
/// WIRING: returned by [`TendermintLightClient::consensus_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TendermintConsensusState {
    /// Verified block height.
    pub height: u64,
    /// Validator-signed 14-leaf RFC-6962 `CometBFT` `Header.Hash()`.
    pub block_hash: [u8; 32],
    /// Authenticated IBC/ABCI `AppHash` at `height`.
    pub app_hash: [u8; 32],
    /// Authenticated `ValidatorSet.Hash()` active at `height`.
    pub validators_hash: [u8; 32],
    /// Authenticated `NextValidatorsHash` committed for `height + 1`.
    pub next_validators_hash: [u8; 32],
    /// Verified BFT Unix timestamp (seconds).
    pub timestamp_secs: u64,
}

/// Stateful IBC ICS-07 `CometBFT` light client.
///
/// Enforces `0 < trusting_period < unbonding_period`, sequential
/// `next_validators_hash` chaining, `> 1/3` Amintoosi-Buchman-Kwon skipping,
/// atomic multi-step bisection across arbitrary validator turnover, bounded
/// consensus-state retention, and permanent fail-closed freeze on proven
/// misbehaviour.
///
/// WIRING: consumed by `settlement::shared_security::execute_tendermint_misbehaviour_slash`
/// and IBC light-client verification paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TendermintLightClient {
    params: TendermintLightParams,
    latest_trusted: TrustedTendermintState,
    consensus_states: std::collections::BTreeMap<u64, TendermintConsensusState>,
    frozen_height: Option<u64>,
    frozen_evidence_id: Option<[u8; 32]>,
}

impl TendermintLightClient {
    /// Initialize an ICS-07 client from a governance-pinned trusted state.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::ConsensusRule`] if `params`, `initial_trusted`,
    /// or `initial_block_hash` fails validation.
    pub fn new(
        mut initial_trusted: TrustedTendermintState,
        initial_block_hash: [u8; 32],
        initial_app_hash: [u8; 32],
        params: TendermintLightParams,
    ) -> Result<Self, AdapterError> {
        params.validate()?;
        if initial_trusted.chain_id.is_empty() || initial_trusted.height == 0 {
            return Err(rule(
                "initial trusted state must carry non-empty chain_id and height > 0",
            ));
        }
        if initial_block_hash == [0u8; 32] {
            return Err(rule("initial trusted block_hash cannot be all zeroes"));
        }
        let _ = build_trusted_validator_map(&initial_trusted)?;
        initial_trusted.trusting_period_secs = params.trusting_period_secs;
        let validators_hash = validator_set_hash(&initial_trusted.validators);
        let mut consensus_states = std::collections::BTreeMap::new();
        consensus_states.insert(
            initial_trusted.height,
            TendermintConsensusState {
                height: initial_trusted.height,
                block_hash: initial_block_hash,
                app_hash: initial_app_hash,
                validators_hash,
                next_validators_hash: initial_trusted.next_validators_hash,
                timestamp_secs: initial_trusted.time_secs,
            },
        );
        Ok(Self {
            params,
            latest_trusted: initial_trusted,
            consensus_states,
            frozen_height: None,
            frozen_evidence_id: None,
        })
    }

    /// Returns `true` once proven misbehaviour has permanently frozen this client.
    ///
    /// Convenience: kept for the CLI and bridge health inspectors.
    #[must_use]
    pub const fn is_frozen(&self) -> bool {
        self.frozen_height.is_some()
    }

    /// Look up the authenticated [`TendermintConsensusState`] finalized at `height`.
    #[must_use]
    pub fn consensus_state(&self, height: u64) -> Option<&TendermintConsensusState> {
        self.consensus_states.get(&height)
    }

    /// Return the current latest trusted light-client state.
    ///
    /// Convenience: kept for the CLI and relayer bisection planners.
    #[must_use]
    pub const fn latest_trusted(&self) -> &TrustedTendermintState {
        &self.latest_trusted
    }

    /// Verify and apply one adjacent or `> 1/3`-skipping header update.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError`] if the client is frozen, the trusting period
    /// expired, or `target` fails skipping/sequential verification.
    ///
    /// Convenience: kept for the CLI and relayer header-update handlers.
    pub fn update(
        &mut self,
        target: &TendermintCommitEvidence,
        now_secs: u64,
    ) -> Result<VerifiedTendermintSkip, AdapterError> {
        if self.is_frozen() {
            return Err(rule("Tendermint light client is permanently frozen"));
        }
        let verified = verify_skipping_commit_bounded(
            &self.latest_trusted,
            target,
            None,
            None,
            now_secs,
            self.params.max_clock_drift_secs,
            self.params.max_height_drift,
        )?;
        self.commit_verified_header(target, &verified);
        Ok(verified)
    }

    /// Verify [`TendermintMisbehaviour`], permanently freeze this light client
    /// fail-closed, and return culpable validators for shared-security slashing.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError`] if the client is already frozen or `evidence`
    /// fails ICS-07 misbehaviour verification.
    pub fn submit_misbehaviour(
        &mut self,
        evidence: &TendermintMisbehaviour,
        now_secs: u64,
    ) -> Result<VerifiedTendermintMisbehaviour, AdapterError> {
        if self.is_frozen() {
            return Err(rule("Tendermint light client is already frozen"));
        }
        let verified =
            verify_tendermint_misbehaviour(&self.latest_trusted, &self.params, evidence, now_secs)?;
        self.frozen_height = Some(verified.header_1_height.min(verified.header_2_height));
        self.frozen_evidence_id = Some(verified.evidence_id);
        Ok(verified)
    }

    fn commit_verified_header(
        &mut self,
        commit: &TendermintCommitEvidence,
        skip: &VerifiedTendermintSkip,
    ) {
        let next_hash = skip.next_validators_hash.unwrap_or([0u8; 32]);
        self.latest_trusted = TrustedTendermintState {
            chain_id: commit.chain_id.clone(),
            height: skip.height,
            time_secs: skip.median_time_secs,
            trusting_period_secs: self.params.trusting_period_secs,
            validators: commit.validators.clone(),
            next_validators_hash: next_hash,
        };
        if !self.consensus_states.contains_key(&skip.height)
            && self.consensus_states.len() >= MAX_STORED_CONSENSUS_STATES
        {
            if let Some(&oldest) = self.consensus_states.keys().next() {
                self.consensus_states.remove(&oldest);
            }
        }
        self.consensus_states.insert(
            skip.height,
            TendermintConsensusState {
                height: skip.height,
                block_hash: skip.block_hash,
                app_hash: skip.app_hash,
                validators_hash: skip.validator_set_hash,
                next_validators_hash: next_hash,
                timestamp_secs: skip.median_time_secs,
            },
        );
    }
}

fn rule(reason: impl Into<String>) -> AdapterError {
    AdapterError::ConsensusRule {
        rule: reason.into(),
    }
}

#[path = "tendermint_bisection.rs"]
mod bisection;

// ---------------------------------------------------------------------------
// The canonical encoding
// ---------------------------------------------------------------------------

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// A varint field: wire type 0. Proto3 drops the field entirely when the value
/// is zero, and so does this encoder - that omission is what a real commit at
/// round 0 signs.
fn put_scalar(out: &mut Vec<u8>, field: u8, value: u64) {
    if value == 0 {
        return;
    }
    out.push(field << 3);
    put_varint(out, value);
}

/// A fixed 64-bit field: wire type 1, little endian. `sfixed64` on the wire.
fn put_fixed64(out: &mut Vec<u8>, field: u8, value: u64) {
    if value == 0 {
        return;
    }
    out.push((field << 3) | 1);
    out.extend_from_slice(&value.to_le_bytes());
}

/// A length-delimited field: wire type 2. Emitted even when empty, because the
/// callers below only use it for embedded messages and byte strings that are
/// structurally present.
fn put_bytes(out: &mut Vec<u8>, field: u8, body: &[u8]) {
    out.push((field << 3) | 2);
    put_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// The sign bytes of one precommit: `MarshalDelimited(CanonicalVote)`.
///
/// Field numbers and types follow `CometBFT`'s
/// `proto/tendermint/types/canonical.proto`:
///
/// ```text
/// CanonicalVote          field 1 type (varint), field 2 height (sfixed64),
///                        field 3 round (sfixed64), field 4 block_id,
///                        field 5 timestamp, field 6 chain identifier
/// CanonicalBlockID       hash = 1, part_set_header = 2
/// CanonicalPartSetHeader total = 1, hash = 2
/// Timestamp              seconds = 1, nanos = 2
/// ```
#[must_use]
pub fn vote_sign_bytes(
    chain_id: &str,
    height: u64,
    round: i64,
    block_hash: &[u8; 32],
    parts_total: u32,
    parts_hash: &[u8; 32],
    (seconds, nanos): (i64, u32),
) -> Vec<u8> {
    let mut part_set_header = Vec::new();
    put_scalar(&mut part_set_header, 1, u64::from(parts_total));
    put_bytes(&mut part_set_header, 2, parts_hash);

    let mut block_id = Vec::new();
    put_bytes(&mut block_id, 1, block_hash);
    put_bytes(&mut block_id, 2, &part_set_header);

    let mut timestamp = Vec::new();
    put_scalar(&mut timestamp, 1, seconds as u64);
    put_scalar(&mut timestamp, 2, u64::from(nanos));

    let mut body = Vec::new();
    put_scalar(&mut body, 1, PRECOMMIT_TYPE);
    put_fixed64(&mut body, 2, height);
    put_fixed64(&mut body, 3, round as u64);
    put_bytes(&mut body, 4, &block_id);
    put_bytes(&mut body, 5, &timestamp);
    if !chain_id.is_empty() {
        put_bytes(&mut body, 6, chain_id.as_bytes());
    }

    let mut out = Vec::new();
    put_varint(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}

// ---------------------------------------------------------------------------
// The adapter
// ---------------------------------------------------------------------------

/// Commit finality for one Tendermint/CometBFT chain.
#[derive(Debug, Clone)]
pub struct TendermintFinalityAdapter {
    descriptor: AdapterDescriptor,
    network: String,
    chain_id: String,
    /// When constructed through consensus intake (`new_pinned`), requires the
    /// commit's validator set to hash to this pinned digest and restricts the
    /// attested root to the validator-signed `block_hash` (preventing unpinned
    /// validator-set forgery and unsigned `app_hash` substitution).
    pinned_validator_set: Option<[u8; 32]>,
    require_pinned_set: bool,
    trusted_era: Option<TendermintEraAnchor>,
    golden: Option<RawConsensusEvidence>,
}

impl TendermintFinalityAdapter {
    /// Binds standalone fixture verification to one network label and chain id.
    /// This is identity, not a validator-set trust anchor, so the domain bridge
    /// remains closed until [`Self::new_pinned`] supplies one.
    #[must_use]
    pub fn new(network: &str, chain_id: &str) -> Self {
        let name = format!("tendermint-commit-{network}");
        Self {
            descriptor: AdapterDescriptor {
                id: AdapterId::from_name(&name),
                name,
                adapter_version: 1,
                accepted_evidence_versions: vec![EVIDENCE_VERSION],
                consensus_kind: "tendermint-bft".to_string(),
                finality_kind: FinalityKind::ProtocolFinality,
                required_depth: REQUIRED_DEPTH,
                time_unit: TimeUnit::UnixSeconds,
                trust_model: TrustModel::HonestMajority { set_size: 0 },
            },
            network: network.to_string(),
            chain_id: chain_id.to_string(),
            pinned_validator_set: None,
            require_pinned_set: false,
            trusted_era: None,
            golden: None,
        }
    }

    /// Consensus-intake constructor: enforces a governance-pinned validator
    /// set, given as the chain's own `ValidatorSet.Hash()` - the value the
    /// header carries in its `validators_hash` field, so an operator can copy
    /// it off any explorer rather than computing a Budlum-specific digest.
    /// Fails closed with [`AdapterError::Unavailable`] when no pin is given.
    #[must_use]
    pub fn new_pinned(network: &str, chain_id: &str, validator_set_hash: Option<[u8; 32]>) -> Self {
        let mut adapter = Self::new(network, chain_id);
        adapter.pinned_validator_set = validator_set_hash.filter(|h| *h != [0u8; 32]);
        adapter.require_pinned_set = true;
        adapter
    }

    /// Attach a pinned-era height and ICS-07 trusting-period bound so retired
    /// committees past `trusting_period` or `max_height_drift` fail closed. The
    /// era bounds an existing validator-set pin; it is not a trust anchor by itself.
    ///
    /// Convenience: kept for the CLI and era-bounded `CometBFT` domain builders.
    #[must_use]
    pub const fn with_trusted_era(mut self, era: TendermintEraAnchor) -> Self {
        self.trusted_era = Some(era);
        self
    }

    /// The chain id this adapter will only ever attest.
    #[must_use]
    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// Attach the known-good evidence sample admission verifies against.
    ///
    /// The sample also fixes the profile's committee size. A BFT adapter that
    /// declares `HonestMajority { set_size: 0 }` is declaring that no party has
    /// to be honest, which is the one thing this chain never says; the number a
    /// reader needs is how many validators the pinned set has, and the admitted
    /// sample is the evidence that says so (it verified against the pin, so its
    /// set *is* the pinned set). Without a sample the constructor cannot know,
    /// and the field stays 0 - so a descriptor taken from a sample-less adapter
    /// is honest about being uninformative rather than guessing.
    #[must_use]
    pub fn with_golden(mut self, golden: RawConsensusEvidence) -> Self {
        if let Ok(decoded) = TendermintCommitEvidence::decode(&golden.payload) {
            if decoded.chain_id == self.chain_id {
                if let Ok(set_size) = u64::try_from(decoded.validators.len()) {
                    self.descriptor.trust_model = TrustModel::HonestMajority { set_size };
                }
            }
        }
        self.golden = Some(golden);
        self
    }

    /// The backing is Ed25519 only: no post-quantum half yet.
    ///
    /// Returned as a method rather than left implicit because the settlement
    /// layer refuses a classical-only quorum on mainnet and testnet
    /// (`settlement::domains::refuse_classical_only_quorum_on_public_networks`), and a
    /// caller building a Budlum quorum out of this attestation has to know
    /// that gate applies to them.
    #[must_use]
    pub const fn is_classical_only_quorum(&self) -> bool {
        true
    }
}

impl ExternalFinalityAdapter for TendermintFinalityAdapter {
    fn descriptor(&self) -> AdapterDescriptor {
        self.descriptor.clone()
    }

    fn has_pinned_trust_anchor(&self) -> bool {
        self.pinned_validator_set.is_some()
    }

    fn verify(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, AdapterError> {
        if evidence.adapter != self.descriptor.id {
            return Err(AdapterError::WrongAdapter {
                expected: self.descriptor.name.clone(),
                found: "another adapter".to_string(),
            });
        }
        // Fail-closed: an adapter bound to an empty (or whitespace-only)
        // network label is a configuration error. Without this guard the
        // `evidence.network != self.network` comparison below would treat
        // `"" == ""` as a match and accept any payload that also carries an
        // empty network, silently turning the adapter into an
        // accept-everything end. Reject every payload instead.
        if self.network.trim().is_empty() {
            return Err(AdapterError::ConsensusRule {
                rule: "TendermintFinalityAdapter network identifier must not be empty".into(),
            });
        }
        if evidence.network != self.network {
            return Err(AdapterError::WrongAdapter {
                expected: self.network.clone(),
                found: evidence.network.clone(),
            });
        }
        if !self
            .descriptor
            .accepted_evidence_versions
            .contains(&evidence.evidence_version)
        {
            return Err(AdapterError::UnsupportedEvidenceVersion {
                version: evidence.evidence_version,
                accepted: EVIDENCE_VERSION.to_string(),
            });
        }
        // One commit is the depth. A caller asking for more is asking for
        // something a single commit cannot give, and is told so rather than
        // handed an attestation that silently lacks it.
        if policy.min_depth > REQUIRED_DEPTH {
            return Err(AdapterError::InsufficientDepth {
                observed: REQUIRED_DEPTH,
                required: policy.min_depth,
            });
        }

        let decoded = TendermintCommitEvidence::decode(&evidence.payload)?;
        decoded.validate_shape()?;

        // The chain id is inside every sign byte, so this check is not a
        // substitute for the signature check: it is the check that the
        // signatures are being verified against the right chain at all.
        if decoded.chain_id != self.chain_id {
            return Err(rule(format!(
                "commit chain id {} is not the pinned chain id {}",
                decoded.chain_id, self.chain_id
            )));
        }

        // The header is what the commit signed, so the header is recomputed.
        // Without this line every other header field - the app hash, the
        // validator-set root, the commit time - is a number the submitter typed
        // next to a real signature.
        let observed_block_hash = decoded.header_hash();
        if observed_block_hash != decoded.block_hash {
            return Err(rule(format!(
                "the header hashes to {} but the commit signed block id {}: the payload's header is not the header that was signed",
                hex::encode(observed_block_hash),
                hex::encode(decoded.block_hash)
            )));
        }

        // With the header hash bound, `app_hash` is a leaf of the tree the
        // validators signed and can be attested directly. Consensus-admitted
        // domains still must match a governance-pinned validator set, which the
        // header's own `validators_hash` ties to the set supplied here.
        let attested_root = if self.require_pinned_set {
            let Some(expected_set) = self.pinned_validator_set else {
                return Err(AdapterError::Unavailable {
                    reason: "no Tendermint validator set is pinned for this domain".to_string(),
                });
            };
            let observed_set = validator_set_hash(&decoded.validators);
            if observed_set != expected_set {
                return Err(rule(
                    "commit validator set does not match the governance-pinned validator-set root",
                ));
            }
            if decoded.validators_hash != expected_set {
                return Err(rule(
                    "the header's validator-set root is not the pinned set, so the commit is not signed by the pinned validators",
                ));
            }
            decoded.app_hash
        } else {
            decoded.app_hash
        };

        if let Some(era) = &self.trusted_era {
            era.params.validate()?;
            let age = policy.now.saturating_sub(era.pinned_time_secs);
            if age >= era.params.trusting_period_secs {
                return Err(AdapterError::Stale {
                    age,
                    max_age: era.params.trusting_period_secs,
                });
            }
            if !height_within_pinned_era(era.pinned_height, decoded.height)
                || !height_within_forward_drift(
                    era.pinned_height,
                    decoded.height,
                    era.params.max_height_drift,
                )
            {
                return Err(rule(format!(
                    "commit height {} escapes pinned era ({}..={}); advance anchor via ICS-07 bisection",
                    decoded.height,
                    era.pinned_height.saturating_add(1),
                    era.pinned_height.saturating_add(era.params.max_height_drift)
                )));
            }
            if decoded.commit_time <= era.pinned_time_secs {
                return Err(rule(
                    "commit BFT time does not strictly advance past pinned era timestamp",
                ));
            }
        }

        if policy.require_declared_match {
            if evidence.declared_height != decoded.height {
                return Err(AdapterError::DeclarationMismatch { field: "height" });
            }
            if evidence.declared_root != attested_root {
                return Err(AdapterError::DeclarationMismatch {
                    field: "state_root",
                });
            }
        }

        let validator_map: std::collections::BTreeMap<[u8; ADDRESS_LEN], &TendermintValidator> =
            decoded.validators.iter().map(|v| (v.address, v)).collect();
        let total = decoded.total_voting_power();
        let required = quorum_threshold(total);
        let mut signed: u128 = 0;
        let mut signers: u64 = 0;
        let mut signed_times: Vec<(u64, u128)> = Vec::with_capacity(decoded.signatures.len());
        for signature in &decoded.signatures {
            let validator = validator_map
                .get(&signature.address)
                .copied()
                .ok_or_else(|| {
                    rule(format!(
                        "the commit carries a signature from {} which is not in the supplied validator set",
                        hex::encode(signature.address)
                    ))
                })?;
            let vote_ts = u64::try_from(signature.timestamp_seconds)
                .map_err(|_| rule("precommit carries a pre-epoch negative timestamp"))?;
            let sign_bytes = decoded.canonical_vote_bytes(signature);
            verify_signature(&sign_bytes, &signature.signature, &validator.public_key).map_err(
                |_| AdapterError::Crypto {
                    what: format!(
                        "validator {} did not sign the canonical precommit for height {} round {}",
                        hex::encode(signature.address),
                        decoded.height,
                        decoded.round
                    ),
                },
            )?;
            let power = u128::from(validator.voting_power);
            signed += power;
            signers += 1;
            signed_times.push((vote_ts, power));
        }

        if signed < required {
            return Err(rule(format!(
                "signed voting power {signed} is below the two-thirds-plus-one threshold {required} of {total}"
            )));
        }

        // Cross-check the unsigned `commit_time` header field against the
        // stake-weighted median of the verified vote timestamps so an ancient
        // commit cannot bypass `policy.max_age` by rewriting `commit_time`.
        signed_times.sort_by_key(|(ts, _)| *ts);
        let half = signed / 2;
        let mut acc_power: u128 = 0;
        let mut median_vote_time = decoded.commit_time;
        for (ts, power) in &signed_times {
            acc_power += *power;
            if acc_power > half {
                median_vote_time = *ts;
                break;
            }
        }
        if decoded.commit_time.abs_diff(median_vote_time) > MAX_COMMIT_TIME_SKEW_SECONDS {
            return Err(rule(format!(
                "commit_time {} diverges from signed precommit median {} by more than {}s",
                decoded.commit_time, median_vote_time, MAX_COMMIT_TIME_SKEW_SECONDS
            )));
        }

        // CometBFT commits are slashable: a validator that double-signs at one
        // height is provably byzantine and loses its bond on the target chain.
        // There is therefore nothing to refuse when the caller requires
        // slashable backing - the backing is. It is stated in `security`
        // below so the caller reads it rather than assumes it.
        if policy.require_slashable && !BACKING_SLASHABLE {
            return Err(AdapterError::UnslashableBacking);
        }

        if policy.max_age != 0 {
            if decoded.commit_time > policy.now.saturating_add(MAX_FUTURE_SECONDS) {
                return Err(rule(format!(
                    "commit timestamp {} exceeds policy clock {} by more than {}s",
                    decoded.commit_time, policy.now, MAX_FUTURE_SECONDS
                )));
            }
            let age = policy.now.saturating_sub(decoded.commit_time);
            if age > policy.max_age {
                return Err(AdapterError::Stale {
                    age,
                    max_age: policy.max_age,
                });
            }
        }

        Ok(FinalityAttestation {
            adapter: self.descriptor.id,
            domain: DomainKey::from_parts(&self.descriptor.id, &self.network),
            height: decoded.height,
            state_root: attested_root,
            finalized_at: decoded.commit_time,
            time_unit: TimeUnit::UnixSeconds,
            security: SecurityBacking::SignatureSet {
                scheme: ObservedScheme::Scheme(SchemeId::ED25519),
                signers,
                required: u64::try_from(required).map_err(|_| rule("quorum above u64"))?,
                total_weight: total,
                slashable: BACKING_SLASHABLE,
            },
            evidence_digest: evidence.digest(),
            adapter_version: self.descriptor.adapter_version,
            evidence_version: evidence.evidence_version,
            attested_block_hash: Some(decoded.block_hash),
            attested_event_root: None,
            attested_tx_root: None,
        })
    }

    fn fault_probes(&self) -> Vec<FaultProbe> {
        let golden_height = self
            .golden
            .as_ref()
            .and_then(|golden| TendermintCommitEvidence::decode(&golden.payload).ok())
            .map(|decoded| decoded.height)
            .unwrap_or(1);

        let mut probes = vec![
            FaultProbe {
                name: "a declared state root the payload does not carry is a mismatch".to_string(),
                patch: BytePatch::DeclaredRoot { value: [0u8; 32] },
                expect: ExpectedRefusal::Kind(RefusalKind::DeclarationMismatch),
            },
            FaultProbe {
                name: "an envelope height the payload does not have is a declaration mismatch"
                    .to_string(),
                patch: BytePatch::DeclaredHeight {
                    value: golden_height.wrapping_add(1),
                },
                expect: ExpectedRefusal::Kind(RefusalKind::DeclarationMismatch),
            },
            FaultProbe {
                name: "a truncated payload must be a refusal, not a partial parse".to_string(),
                patch: BytePatch::TruncatePayload { keep: 16 },
                expect: ExpectedRefusal::Kind(RefusalKind::Malformed),
            },
            FaultProbe {
                name: "an evidence version the adapter does not read must be refused".to_string(),
                patch: BytePatch::EvidenceVersion {
                    value: EVIDENCE_VERSION + 1,
                },
                expect: ExpectedRefusal::Kind(RefusalKind::UnsupportedEvidenceVersion),
            },
            FaultProbe {
                name: "the same adapter must not attest a different network".to_string(),
                patch: BytePatch::Network {
                    value: "not-the-pinned-network".to_string(),
                },
                expect: ExpectedRefusal::Kind(RefusalKind::WrongAdapter),
            },
        ];

        // A payload-level signature corruption, only when a golden sample is
        // attached. The offset is found by searching the encoded payload for
        // the signature's own bytes, so the probe follows the encoding instead
        // of hard-coding an offset that a field change would silently move.
        if let Some(golden) = &self.golden {
            if let Ok(decoded) = TendermintCommitEvidence::decode(&golden.payload) {
                if let Some(first) = decoded.signatures.first() {
                    if let (Some(prefix), Some(&first_byte)) =
                        (first.signature.get(..8), first.signature.first())
                    {
                        if first.signature.len() == SIGNATURE_LEN {
                            if let Some(offset) = golden
                                .payload
                                .windows(8)
                                .position(|window| window == prefix)
                            {
                                let replacement = if first_byte == 0 { 1 } else { 0 };
                                probes.push(FaultProbe {
                                    name:
                                        "one bit of one signature must be refused as a crypto failure"
                                            .to_string(),
                                    patch: BytePatch::InPayload {
                                        offset,
                                        bytes: vec![replacement],
                                    },
                                    expect: ExpectedRefusal::Kind(RefusalKind::Crypto),
                                });
                            }
                        }
                    }
                }
            }
        }

        // Three attacks on the quorum itself, built from the payload's own
        // field offsets. Each is a fault an adapter that counts what it was
        // handed (instead of what it verified) would accept: the offsets are
        // derived by `field_offsets`, so a wire change moves the probe with
        // the field instead of leaving it pointed at the wrong integer.
        if let Some(golden) = &self.golden {
            if let Ok(decoded) = TendermintCommitEvidence::decode(&golden.payload) {
                let offsets = decoded.field_offsets();

                // A. One validator with zero power. The adapter must refuse
                //    the set, not silently count a member that cannot sign.
                if let Some(at) = offsets.first_validator_power_at {
                    probes.push(FaultProbe {
                        name: "a zero-power validator must be refused, not counted".to_string(),
                        patch: BytePatch::InPayload {
                            offset: at,
                            bytes: 0u64.to_le_bytes().to_vec(),
                        },
                        expect: ExpectedRefusal::Kind(RefusalKind::ConsensusRule),
                    });
                }

                // B. The same validator twice in the set. Two entries for one
                //    key is how a commit buys a quorum with one signature.
                if decoded.validators.len() >= 2 {
                    let entry_bytes = ADDRESS_LEN + PUBLIC_KEY_LEN + 8;
                    let first_at = offsets.validators_len_at.saturating_add(8);
                    let second_at = first_at.saturating_add(entry_bytes);
                    if let Some(first) = golden.payload.get(first_at..second_at) {
                        probes.push(FaultProbe {
                            name: "a duplicated validator entry must be refused".to_string(),
                            patch: BytePatch::InPayload {
                                offset: second_at,
                                bytes: first.to_vec(),
                            },
                            expect: ExpectedRefusal::Kind(RefusalKind::ConsensusRule),
                        });
                    }
                }

                // C. The same signature twice. A duplicated precommit must
                //    not add its power a second time.
                if decoded.signatures.len() >= 2 {
                    if let (Some(first_at), Some(len_at)) = (
                        offsets.first_signature_address_at,
                        offsets.first_signature_len_at,
                    ) {
                        let first_len = decoded.signatures.first().map_or(0, |s| s.signature.len());
                        let end = len_at.saturating_add(8).saturating_add(first_len);
                        // `get` rather than `[]`: a slice that does not fit is
                        // a probe that cannot be built, and this function
                        // reports that by not emitting the probe - it must not
                        // panic on a golden sample whose encoding disagrees
                        // with the offsets derived from it.
                        if let Some(first) = golden.payload.get(first_at..end) {
                            let second_entry_bytes = ADDRESS_LEN + 8 + 4 + 8 + first_len;
                            probes.push(FaultProbe {
                                name: "a duplicated signature must not add power twice".to_string(),
                                patch: BytePatch::InPayload {
                                    offset: first_at.saturating_add(second_entry_bytes),
                                    bytes: first.to_vec(),
                                },
                                expect: ExpectedRefusal::Kind(RefusalKind::ConsensusRule),
                            });
                        }
                    }
                }
            }
        }

        // Two attacks that change what the commit *means* rather than what it
        // contains: a set that can no longer reach the threshold, and a commit
        // signed for a different chain. Both are reachable by rewriting one
        // integer or one byte of the payload, which is exactly the kind of
        // forgery a submitter controls the bytes for.
        if let Some(golden) = &self.golden {
            if let Ok(decoded) = TendermintCommitEvidence::decode(&golden.payload) {
                let offsets = decoded.field_offsets();

                // D. Raise a NON-signing validator's power. Total (and so the
                //    threshold) goes up while signed power does not, so the
                //    commit becomes sub-threshold with every signature still
                //    valid. Lowering a signer's power would move `signed` and
                //    `total` together and might leave the ratio satisfied.
                if decoded.validators.len() >= 2 {
                    let signed: std::collections::BTreeSet<[u8; ADDRESS_LEN]> =
                        decoded.signatures.iter().map(|s| s.address).collect();
                    let entry_bytes = ADDRESS_LEN + PUBLIC_KEY_LEN + 8;
                    let first_at = offsets.validators_len_at.saturating_add(8);
                    if let Some(index) = decoded
                        .validators
                        .iter()
                        .position(|v| !signed.contains(&v.address))
                    {
                        let offset = first_at.saturating_add(index.saturating_mul(entry_bytes))
                            + ADDRESS_LEN
                            + PUBLIC_KEY_LEN;
                        probes.push(FaultProbe {
                            name: "a set that cannot reach the threshold must be refused"
                                .to_string(),
                            patch: BytePatch::InPayload {
                                offset,
                                bytes: u64::MAX.to_le_bytes().to_vec(),
                            },
                            expect: ExpectedRefusal::Kind(RefusalKind::ConsensusRule),
                        });
                    }
                }

                // E. One byte of the chain id, so the commit claims a chain the
                //    adapter was not pinned to. The byte is derived from the
                //    payload's own chain id rather than assumed ASCII.
                if let Some(first) = decoded.chain_id.bytes().next() {
                    let flipped = if first == 0 { 1 } else { first.wrapping_sub(1) };
                    probes.push(FaultProbe {
                        name: "a commit for another chain id must be refused".to_string(),
                        patch: BytePatch::InPayload {
                            offset: 8,
                            bytes: vec![flipped],
                        },
                        expect: ExpectedRefusal::Kind(RefusalKind::ConsensusRule),
                    });
                }
            }
        }

        probes
    }

    fn golden_evidence(&self) -> Option<RawConsensusEvidence> {
        self.golden.clone()
    }

    /// The parent block hash the verified block header commits to. Read only
    /// from evidence this adapter re-verifies here, so a payload that does not
    /// verify binds no parent, and a zero hash is no parent.
    fn attested_parent(&self, evidence: &RawConsensusEvidence) -> Option<[u8; 32]> {
        self.verify(evidence, &VerificationPolicy::reverification())
            .ok()?;
        let bundle = TendermintCommitEvidence::decode(&evidence.payload).ok()?;
        let parent = bundle.last_block_hash;
        (parent != [0u8; 32]).then_some(parent)
    }
}

/// Whether a Tendermint commit's backing is slashable on the target chain.
/// It is: equivocation at one height is provable from two signed commits.
pub const BACKING_SLASHABLE: bool = true;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::core::address::Address;

    /// A set whose powers differ hashes in the order the chain keeps it:
    /// highest power first, ties by address. The same leaves in address
    /// order give another root, which no header would commit to.
    #[test]
    fn the_set_hash_orders_by_power_then_address() {
        let v = |address: u8, voting_power: u64| TendermintValidator {
            address: [address; ADDRESS_LEN],
            public_key: [address.wrapping_add(100); PUBLIC_KEY_LEN],
            voting_power,
        };
        let shuffled = [v(1, 10), v(4, 20), v(2, 30), v(3, 20)];
        let chain_order = [v(2, 30), v(3, 20), v(4, 20), v(1, 10)];
        let address_order = [v(1, 10), v(2, 30), v(3, 20), v(4, 20)];
        let root_of = |set: &[TendermintValidator]| {
            let leaves: Vec<Vec<u8>> = set.iter().map(simple_validator_bytes).collect();
            merkle_root(&leaves)
        };
        assert_eq!(validator_set_hash(&shuffled), root_of(&chain_order));
        assert_ne!(validator_set_hash(&shuffled), root_of(&address_order));
    }
    use crate::cross_domain::external::selftest::{admit, ProbeOutcome};
    use crate::crypto::primitives::KeyPair;

    /// A real `noble-1` commit at height 64239414, captured from a public
    /// `CometBFT` RPC (`/commit` and `/validators?height=64239414`) and reduced
    /// to the fields this adapter reads. The validator addresses are the
    /// `SHA256(public_key)[..20]` of the keys in the same capture, and all
    /// five signatures in it verify against those keys under the canonical
    /// encoding below - that is what makes this a golden sample rather than a
    /// transcript.
    ///
    /// `timestamp_seconds` and `timestamp_nanos` are the RPC's RFC3339 vote
    /// timestamps, which were e.g. `2026-11-18T07:18:55.949535266Z` for the
    /// first signer. They are carried numerically because the adapter's wire
    /// shape is numeric; nothing here parses calendar text.
    const NOBLE_COMMIT_JSON: &str = r#"{"chain_id":"noble-1","height":64239414,"round":0,"block_hash":"8B3E0A7F14EF04EC5A3DE98CE214249D9F49711DAACD2BAB433BA9785583F394","parts_total":1,"app_hash":"789D3D6D36565DDA8721303A0CC1067E1D34F5A67800FB941ACB077382F3BED2","commit_time_seconds":1794986334,"commit_time_nanos":763902047,"version_block":11,"validators_hash":"963D149C5AE6A27D84F5CCC474C87BF7B6692AB343D30498A6AA57B05C4BA9F3","next_validators_hash":"963D149C5AE6A27D84F5CCC474C87BF7B6692AB343D30498A6AA57B05C4BA9F3","consensus_hash":"BF63703F8272504006C3E6DC34173DF3837F2ABA15DB8F50500A36E4AF2EAC0E","last_commit_hash":"11EECF9A418C2B6FDC0F3CB5D123002DB35BE55DF99C93D55917BE5FA87DA90E","data_hash":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","last_results_hash":"098E3F4771A7E13B1A823EAA8C3957D749D63B0B4FAACCAB1B70708FC3A5FF0F","evidence_hash":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","proposer_address":"417E75EF24DE0207B9BFD235331F4897AD28738A","last_block_hash":"84749CA34E94DC82F5E9AFFD2DF8144EF036BAC79732246361B3CCC19C1DB56B","last_parts_total":1,"last_parts_hash":"30BEB5B9E10138A3E46B706C50184D741447BCB0D35519FCDD8E38DD6264FDAC","validators":[{"address":"417E75EF24DE0207B9BFD235331F4897AD28738A","public_key":"233B590A7507763A0583CE319077EE0AE134F7148091C25B25E814ED5A058D7E","voting_power":1},{"address":"4E4BF0D6B90FCEC903166CA9909EDA38871BC7C5","public_key":"41B7B382A21E603DE1309C95449F2DEA84A1ED7F9649840FE8DA6D0D7447BDDB","voting_power":1},{"address":"7259FA8ABEE6365224E8917262A077D8F21C215E","public_key":"A93CEEDCBB78EFBB56EBBC0962929D9D93F5DFCF0AC8AED7DA922334C1E791D3","voting_power":1},{"address":"913A87C9053EE31DC75DBC0711499841F4FE41D2","public_key":"C3FA937121CB48D92607E2813C9E11E664C5B25D4808C00A2FACA8D77887C279","voting_power":1},{"address":"9814A41D7ADECFC8686C1B551CFE12A5529CCF47","public_key":"EAC07122ADBDDEF6FE94FD95172E3189C30085D499645D9BABA6AD00FF01B4A3","voting_power":1},{"address":"D1AD8B58C084D0E6014ACEADD5B44E9458F11A58","public_key":"BF8F447AF3D9BE00578A370D001F843C89782025F886482751A2832E5320AEFF","voting_power":1},{"address":"F21F8BD8AB575EC5D5B3B691080830CCEC51BD1D","public_key":"49A8CD065495568AE199F166CF8F7F3170D0D036E8E9CEA8A2C869F79F1F3403","voting_power":1}],"signatures":[{"validator_address":"4E4BF0D6B90FCEC903166CA9909EDA38871BC7C5","timestamp":"2026-11-18T07:18:55.949535266Z","signature":"FA5C29908B26F44BEF52173B81F681D08681BE67044D30B7B6EA316B06DB665C82E26C656C275839A15DDBCD137F7430B5529545A75A5DABA4FACB42980DF407","timestamp_seconds":1794986335,"timestamp_nanos":949535266},{"validator_address":"7259FA8ABEE6365224E8917262A077D8F21C215E","timestamp":"2026-11-18T07:18:55.91613621Z","signature":"5CC6DDE372ECD598B1A2919CE182F837ED077F46FFD9729CC4E0E90649EADE070B4CD8E982F9BEEE4FF943AF66F55F4398414FEC0032160E13567A03153FF302","timestamp_seconds":1794986335,"timestamp_nanos":916136210},{"validator_address":"913A87C9053EE31DC75DBC0711499841F4FE41D2","timestamp":"2026-11-18T07:18:55.972621579Z","signature":"0DB93F558994717907001F0CDFFFBB774C09B136A67FCE121D711532DA87D45C4665D6C89011268EE0AE7C125A31893AC28E8B7EE2835C82E50B27166583310D","timestamp_seconds":1794986335,"timestamp_nanos":972621579},{"validator_address":"D1AD8B58C084D0E6014ACEADD5B44E9458F11A58","timestamp":"2026-11-18T07:18:55.975841154Z","signature":"BFC42102253DC47C97B1C3BE0978574C95AE0251B585083EA1B4501FC263A3AF34CA091914DB18FA816AB392CEF15C781E8B45482BA58D79B06C3F5BF596A703","timestamp_seconds":1794986335,"timestamp_nanos":975841154},{"validator_address":"F21F8BD8AB575EC5D5B3B691080830CCEC51BD1D","timestamp":"2026-11-18T07:18:55.920354751Z","signature":"A60C0AD32F60BA0B4D6923A0A39DDD4768AB6127415D601DFF56228CBD606264605B9946272E24ADFFA76DFD4F344EB981308A95925B262926A793160609A503","timestamp_seconds":1794986335,"timestamp_nanos":920354751}],"parts_hash":"8C02B74E3120E2416FD0016D96242719486ED754BF350E378ABD11751ABDB1DC"}"#;

    /// The canonical precommit sign bytes for the noble commit's first
    /// signature, computed independently and checked against the live
    /// signature. Pinned so a refactor of the encoder cannot silently change
    /// the bytes - which would be invisible, because a wrong encoder simply
    /// refuses every real commit.
    ///
    /// Decoded by hand, it is: `0x6C` (message length 108), `08 02` (precommit
    /// type), `11` + 8 bytes (sfixed64 height 64239414), `22 48` (block id, 72
    /// bytes: hash + part-set header with total 1 and the real part-set hash),
    /// `2A 0C` (timestamp), `32 07 "noble-1"`. There is no round field: proto3
    /// omits a zero round, which is exactly what a round-0 commit signs.
    const NOBLE_FIRST_SIGN_BYTES_HEX: &str = "6C0802113637D4030000000022480A208B3E0A7F14EF04EC5A3DE98CE214249D9F49711DAACD2BAB433BA9785583F3941224080112208C02B74E3120E2416FD0016D96242719486ED754BF350E378ABD11751ABDB1DC2A0C08DFA2F5D70610A284E3C40332076E6F626C652D31";

    #[derive(serde::Deserialize)]
    struct Fixture {
        chain_id: String,
        height: u64,
        round: i64,
        block_hash: String,
        parts_total: u32,
        parts_hash: String,
        app_hash: String,
        commit_time_seconds: u64,
        commit_time_nanos: u32,
        version_block: u64,
        validators_hash: String,
        next_validators_hash: String,
        consensus_hash: String,
        last_commit_hash: String,
        data_hash: String,
        last_results_hash: String,
        evidence_hash: String,
        proposer_address: String,
        last_block_hash: String,
        last_parts_total: u32,
        last_parts_hash: String,
        validators: Vec<FixtureValidator>,
        signatures: Vec<FixtureSignature>,
    }

    #[derive(serde::Deserialize)]
    struct FixtureValidator {
        address: String,
        public_key: String,
        voting_power: u64,
    }

    #[derive(serde::Deserialize)]
    struct FixtureSignature {
        validator_address: String,
        timestamp_seconds: i64,
        timestamp_nanos: u32,
        signature: String,
    }

    fn fixed<const N: usize>(hex_text: &str) -> [u8; N] {
        let bytes = hex::decode(hex_text).expect("fixture hex decodes");
        assert_eq!(bytes.len(), N, "fixture field width");
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes);
        out
    }

    fn noble_commit() -> TendermintCommitEvidence {
        let fixture: Fixture =
            serde_json::from_str(NOBLE_COMMIT_JSON).expect("golden fixture parses");
        TendermintCommitEvidence {
            chain_id: fixture.chain_id,
            height: fixture.height,
            round: fixture.round,
            block_hash: fixed(&fixture.block_hash),
            parts_total: fixture.parts_total,
            parts_hash: fixed(&fixture.parts_hash),
            version_block: fixture.version_block,
            last_block_hash: fixed(&fixture.last_block_hash),
            last_parts_total: fixture.last_parts_total,
            last_parts_hash: fixed(&fixture.last_parts_hash),
            last_commit_hash: fixed(&fixture.last_commit_hash),
            data_hash: fixed(&fixture.data_hash),
            validators_hash: fixed(&fixture.validators_hash),
            next_validators_hash: fixed(&fixture.next_validators_hash),
            consensus_hash: fixed(&fixture.consensus_hash),
            app_hash: fixed(&fixture.app_hash),
            last_results_hash: fixed(&fixture.last_results_hash),
            evidence_hash: fixed(&fixture.evidence_hash),
            proposer_address: fixed(&fixture.proposer_address),
            commit_time: fixture.commit_time_seconds,
            commit_time_nanos: fixture.commit_time_nanos,
            validators: fixture
                .validators
                .iter()
                .map(|v| TendermintValidator {
                    address: fixed(&v.address),
                    public_key: fixed(&v.public_key),
                    voting_power: v.voting_power,
                })
                .collect(),
            signatures: fixture
                .signatures
                .iter()
                .map(|s| TendermintSignature {
                    address: fixed(&s.validator_address),
                    timestamp_seconds: s.timestamp_seconds,
                    timestamp_nanos: s.timestamp_nanos,
                    signature: hex::decode(&s.signature).expect("signature hex"),
                })
                .collect(),
        }
    }

    fn adapter() -> TendermintFinalityAdapter {
        TendermintFinalityAdapter::new("noble", "noble-1")
    }

    fn policy() -> VerificationPolicy {
        VerificationPolicy::strict(1_794_986_334)
    }

    fn evidence_for(
        adapter: &TendermintFinalityAdapter,
        commit: &TendermintCommitEvidence,
    ) -> RawConsensusEvidence {
        RawConsensusEvidence {
            adapter: adapter.descriptor().id,
            evidence_version: EVIDENCE_VERSION,
            network: "noble".to_string(),
            payload: commit.encode().expect("payload encodes"),
            declared_height: commit.height,
            declared_root: commit.app_hash,
            submitter: Address([7u8; 32]),
        }
    }

    /// Re-signs every signature of `commit` with the key that owns its address,
    /// so a test can build a commit that is wrong in exactly one respect and
    /// still carries valid signatures - the only way to test what happens
    /// *after* the signature check.
    fn resign(commit: &mut TendermintCommitEvidence, keys: &[KeyPair]) {
        let messages: Vec<Vec<u8>> = commit
            .signatures
            .iter()
            .map(|signature| commit.canonical_vote_bytes(signature))
            .collect();
        for (signature, message) in commit.signatures.iter_mut().zip(messages) {
            let key = keys
                .iter()
                .find(|key| validator_address_of(&key.public_key_bytes()) == signature.address)
                .expect("a key for every signer");
            signature.signature = key.sign(&message).to_vec();
        }
    }

    fn keys(count: usize) -> Vec<KeyPair> {
        (0..count)
            .map(|index| {
                // Fixed seeds, so a failing test names the same key on every
                // run and every machine.
                let mut seed = [0u8; 32]; // ed25519 seed width, `KeyPair::from_seed`
                seed[0] = index as u8 + 1;
                seed[seed.len() - 1] = 0x5A;
                KeyPair::from_seed(&seed).expect("deterministic test key")
            })
            .collect()
    }

    /// A synthetic commit over `keys` with the given powers and the first
    /// `signers` keys signing. Round 1 on purpose: the real golden sample is a
    /// round-0 commit, where the round field is omitted from the sign bytes,
    /// so only a non-zero round exercises its encoding.
    fn synthetic_commit(powers: &[u64], signers: usize) -> TendermintCommitEvidence {
        let keyring = keys(powers.len());
        let validators: Vec<TendermintValidator> = keyring
            .iter()
            .zip(powers)
            .map(|(key, power)| TendermintValidator {
                address: validator_address_of(&key.public_key_bytes()),
                public_key: key.public_key_bytes(),
                voting_power: *power,
            })
            .collect();
        let signatures = validators
            .iter()
            .take(signers)
            .map(|validator| TendermintSignature {
                address: validator.address,
                timestamp_seconds: 1_700_000_000,
                timestamp_nanos: 7,
                signature: vec![0u8; SIGNATURE_LEN],
            })
            .collect();
        let mut commit = TendermintCommitEvidence {
            chain_id: "noble-1".to_string(),
            height: 64_239_500,
            round: 1,
            block_hash: [0u8; 32],
            parts_total: 3,
            parts_hash: [0x22; 32],
            version_block: 11,
            last_block_hash: [0x44; 32],
            last_parts_total: 1,
            last_parts_hash: [0x45; 32],
            last_commit_hash: [0x46; 32],
            data_hash: [0x47; 32],
            validators_hash: validator_set_hash(&validators),
            next_validators_hash: validator_set_hash(&validators),
            consensus_hash: [0x48; 32],
            app_hash: [0x33; 32],
            last_results_hash: [0x49; 32],
            evidence_hash: [0x4A; 32],
            proposer_address: [0x4B; 20],
            commit_time: 1_700_000_000,
            commit_time_nanos: 0,
            validators,
            signatures,
        };
        // Seal the header the way a producer does: the block id is the header's
        // own hash, so the payload is internally consistent before any negative
        // test touches one field of it.
        commit.block_hash = commit.header_hash();
        resign(&mut commit, &keyring);
        commit
    }

    #[test]
    fn empty_network_adapter_refuses_evidence_fail_closed() {
        // An adapter constructed with an empty network label is a
        // configuration error. It must refuse every evidence payload
        // fail-closed instead of accepting payloads that also carry an
        // empty network (where `"" == ""` would otherwise match).
        let adapter = TendermintFinalityAdapter::new("", "");
        let raw = RawConsensusEvidence {
            adapter: adapter.descriptor().id,
            evidence_version: EVIDENCE_VERSION,
            network: String::new(),
            payload: Vec::new(),
            declared_height: 0,
            declared_root: [0u8; 32],
            submitter: crate::core::address::Address([0u8; 32]),
        };
        let err = adapter
            .verify(&raw, &VerificationPolicy::strict(0))
            .unwrap_err();
        assert!(
            matches!(&err, AdapterError::ConsensusRule { rule } if rule.contains("empty")),
            "empty-network adapter must refuse fail-closed, got {err:?}"
        );
    }

    #[test]
    fn the_header_hash_reproduces_the_real_noble_block_hash() {
        // The commit's `block_id.hash` is `Header.Hash()`. The rule here -
        // fourteen protobuf-wrapped leaves, RFC-6962 - has to produce it from
        // the header fields alone, or nothing else in this file means anything:
        // an adapter that cannot rebuild the signed object is verifying a
        // signature over bytes it invented.
        let commit = noble_commit();
        assert_eq!(
            hex::encode_upper(commit.header_hash()),
            "8B3E0A7F14EF04EC5A3DE98CE214249D9F49711DAACD2BAB433BA9785583F394"
        );
        assert_eq!(commit.header_hash(), commit.block_hash);
    }

    /// One real block from one real chain: the header fields, and the block id
    /// the chain's validators signed over them.
    struct KnownHeader {
        chain_id: &'static str,
        height: u64,
        version_block: u64,
        commit_time: u64,
        commit_time_nanos: u32,
        last_block_hash: &'static str,
        last_parts_total: u32,
        last_parts_hash: &'static str,
        last_commit_hash: &'static str,
        data_hash: &'static str,
        validators_hash: &'static str,
        next_validators_hash: &'static str,
        consensus_hash: &'static str,
        app_hash: &'static str,
        last_results_hash: &'static str,
        evidence_hash: &'static str,
        proposer_address: &'static str,
        block_hash: &'static str,
    }

    /// Three chains, three eras of header, one rule.
    ///
    /// `noble-1` is the small case. `cosmoshub-4` and `osmosis-1` are the
    /// adversarial ones: a hundred validators rather than seven, a chain id of a
    /// different length, and sub-second timestamps that are not the noble one.
    /// An encoder that happened to fit the first chain would not fit these, and
    /// an encoder that fits all three is the encoder `CometBFT` has.
    const KNOWN_HEADERS: &[KnownHeader] = &[
        KnownHeader {
            chain_id: "cosmoshub-4",
            height: 33_936_991,
            version_block: 11,
            commit_time: 1_795_016_072,
            commit_time_nanos: 558_441_864,
            last_block_hash: "3FDAADF5E8572B7DC7D6C88D6E481922D1772EDE08F3D0C65D0FE3EE7C16E571",
            last_parts_total: 1,
            last_parts_hash: "37EEE86227C256297D04EE82472CC8D9647DAE7FF01BFDBF7CA9FCA73820473A",
            last_commit_hash: "602436BBD52533E93A01AA3195C50CBBE6C004B8DD83B347A5F2944F9155E530",
            data_hash: "FED88B2A455A8550D5B14A7B6CB10CE260751CEBACE81F1D444A84CEAE88B679",
            validators_hash: "ADAE13380ABD71F125A337AF16E06270E61B325F5945404A17324E62503B95C9",
            next_validators_hash:
                "ADAE13380ABD71F125A337AF16E06270E61B325F5945404A17324E62503B95C9",
            consensus_hash: "20CA5E3F42E07A0CDB7BD986EFF1947A23FC27FF47204303E082BC44BB348E0B",
            app_hash: "B40E784CD0CC424FFA157D9C93FEDD47843D0A6D33C7B82515BFADE91444B069",
            last_results_hash: "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            evidence_hash: "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            proposer_address: "2199EAE894CA391FA82F01C2C614BFEB103D056C",
            block_hash: "F5C757B2219B47E20F0B04FEA489B56891CD43EFB28D21F9937949C89A8CF5E7",
        },
        KnownHeader {
            chain_id: "osmosis-1",
            height: 75_461_800,
            version_block: 11,
            commit_time: 1_795_016_006,
            commit_time_nanos: 643_242_144,
            last_block_hash: "3E6B89EE84B3CFA9AED58DDCE4DE89E5533E20DC8B3BA2D595E9FDD2A08F310C",
            last_parts_total: 1,
            last_parts_hash: "67DBFA2B599957889E91E720E3B50BB9FB3DD81ED7461F09DF88A6A7FEB7E73F",
            last_commit_hash: "A64C9820783852B09A3FF14D668FDC1F7DE11DC37C27E2492F15866E5D8EF843",
            data_hash: "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            validators_hash: "E01ED3ED9D6434ECB8C36C5013560BF5D691F970C70A62EAFC1B3BBC438ACEF2",
            next_validators_hash:
                "E01ED3ED9D6434ECB8C36C5013560BF5D691F970C70A62EAFC1B3BBC438ACEF2",
            consensus_hash: "2484BBA8B99E531E1A3F6422362E7D3EEB99A8325119968A355F05C09EEDD40B",
            app_hash: "AF5A1A6496C699BA1AD4A1618DF86A8002CF67B3B4BD82F7E83D1D382D73D4F9",
            last_results_hash: "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            evidence_hash: "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            proposer_address: "66B69666EBF776E7EBCBE197ABA466A712E27076",
            block_hash: "96F5721360C82B3FB9113584BB55623576C6A5BA63EBF8FA0CD40A2BED3C335C",
        },
    ];

    fn header_only(header: &KnownHeader) -> TendermintCommitEvidence {
        let bytes32 = |text: &str| -> [u8; 32] {
            let raw = hex::decode(text).expect("32-byte hex");
            <[u8; 32]>::try_from(raw.as_slice()).expect("32 bytes")
        };
        let proposer = hex::decode(header.proposer_address).expect("address hex");
        TendermintCommitEvidence {
            chain_id: header.chain_id.to_string(),
            height: header.height,
            round: 0,
            block_hash: bytes32(header.block_hash),
            parts_total: 1,
            parts_hash: [0u8; 32],
            version_block: header.version_block,
            last_block_hash: bytes32(header.last_block_hash),
            last_parts_total: header.last_parts_total,
            last_parts_hash: bytes32(header.last_parts_hash),
            last_commit_hash: bytes32(header.last_commit_hash),
            data_hash: bytes32(header.data_hash),
            validators_hash: bytes32(header.validators_hash),
            next_validators_hash: bytes32(header.next_validators_hash),
            consensus_hash: bytes32(header.consensus_hash),
            app_hash: bytes32(header.app_hash),
            last_results_hash: bytes32(header.last_results_hash),
            evidence_hash: bytes32(header.evidence_hash),
            proposer_address: <[u8; ADDRESS_LEN]>::try_from(proposer.as_slice())
                .expect("20-byte address"),
            commit_time: header.commit_time,
            commit_time_nanos: header.commit_time_nanos,
            validators: Vec::new(),
            signatures: Vec::new(),
        }
    }

    #[test]
    fn the_header_hash_rule_reproduces_three_live_chains_not_one() {
        for header in KNOWN_HEADERS {
            let computed = header_only(header).header_hash();
            assert_eq!(
                hex::encode_upper(computed),
                header.block_hash,
                "{} at {} did not reproduce its own block id",
                header.chain_id,
                header.height
            );
        }
    }

    #[test]
    fn every_header_field_is_covered_by_the_block_id() {
        let commit = noble_commit();
        let original = commit.header_hash();
        // A named alias keeps the table readable: every entry is one field
        // name and one closure that perturbs that field.
        type FieldMutation<'a> = (&'a str, Box<dyn Fn(&mut TendermintCommitEvidence)>);
        let mutations: Vec<FieldMutation<'_>> = vec![
            (
                "chain_id",
                Box::new(|c: &mut TendermintCommitEvidence| c.chain_id = "noble-2".to_string()),
            ),
            (
                "height",
                Box::new(|c: &mut TendermintCommitEvidence| c.height += 1),
            ),
            (
                "version",
                Box::new(|c: &mut TendermintCommitEvidence| c.version_block += 1),
            ),
            (
                "commit_time",
                Box::new(|c: &mut TendermintCommitEvidence| c.commit_time += 1),
            ),
            (
                "commit_time_nanos",
                Box::new(|c: &mut TendermintCommitEvidence| c.commit_time_nanos += 1),
            ),
            (
                "last_block_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.last_block_hash = [0xA1; 32]),
            ),
            (
                "last_parts_total",
                Box::new(|c: &mut TendermintCommitEvidence| c.last_parts_total += 1),
            ),
            (
                "last_parts_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.last_parts_hash = [0xA2; 32]),
            ),
            (
                "last_commit_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.last_commit_hash = [0xA3; 32]),
            ),
            (
                "data_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.data_hash = [0xA4; 32]),
            ),
            (
                "next_validators_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.next_validators_hash = [0xA5; 32]),
            ),
            (
                "consensus_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.consensus_hash = [0xA6; 32]),
            ),
            (
                "app_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.app_hash = [0xA7; 32]),
            ),
            (
                "last_results_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.last_results_hash = [0xA8; 32]),
            ),
            (
                "evidence_hash",
                Box::new(|c: &mut TendermintCommitEvidence| c.evidence_hash = [0xA9; 32]),
            ),
            (
                "proposer_address",
                Box::new(|c: &mut TendermintCommitEvidence| c.proposer_address = [0xAA; 20]),
            ),
        ];
        for (name, mutate) in mutations {
            let mut tampered = commit.clone();
            mutate(&mut tampered);
            assert_ne!(
                tampered.header_hash(),
                original,
                "mutating {name} left the header hash unchanged, so it is not covered"
            );
            // And the adapter refuses it: the payload's header is then not the
            // header the validators signed.
            let adapter = adapter();
            let error = adapter
                .verify(&evidence_for(&adapter, &tampered), &policy())
                .expect_err("a header that does not hash to the block id is not the signed header");
            assert!(
                matches!(error, AdapterError::ConsensusRule { .. }),
                "{name}: expected a consensus-rule refusal, got {error:?}"
            );
        }
    }

    #[test]
    fn a_validator_set_that_is_not_the_headers_is_refused() {
        let adapter = adapter();
        let mut commit = noble_commit();
        // A different set with a matching quorum, and a header that still claims
        // the original root.
        commit.validators[0].voting_power = 5;
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("a set that does not hash to the header's root is not the set");
        match error {
            AdapterError::ConsensusRule { rule } => {
                assert!(rule.contains("validator-set root"), "{rule}");
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_pinned_digest_is_the_chains_own_validator_set_root() {
        // A pin an operator cannot read off the chain is a pin they will get
        // wrong. `validator_set_commitment` and `validator_set_hash` are the
        // same function, and its output is the header's `validators_hash`.
        let commit = noble_commit();
        assert_eq!(
            validator_set_hash(&commit.validators),
            commit.validators_hash
        );
        assert_eq!(
            validator_set_commitment(&commit.validators),
            commit.validators_hash
        );
    }

    #[test]
    fn a_real_noble_commit_verifies_and_attests_its_block() {
        let adapter = adapter();
        let commit = noble_commit();
        let attestation = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect("the real mainnet commit verifies");

        assert_eq!(attestation.height, 64_239_414);
        crate::domain::finality_proof_model::FinalityProofShape::from_external_attestation(
            &adapter.descriptor(),
            &attestation,
        )
        .expect("a verified attestation has a canonical proof shape");
        assert_eq!(attestation.finalized_at, 1_794_986_334);
        assert_eq!(attestation.time_unit, TimeUnit::UnixSeconds);
        assert_eq!(attestation.state_root, commit.app_hash);
        assert_eq!(attestation.attested_block_hash, Some(commit.block_hash));
        assert_eq!(attestation.adapter, adapter.descriptor().id);
        assert_eq!(attestation.evidence_version, EVIDENCE_VERSION);

        match attestation.security {
            SecurityBacking::SignatureSet {
                scheme,
                signers,
                required,
                total_weight,
                slashable,
            } => {
                assert_eq!(scheme, ObservedScheme::Scheme(SchemeId::ED25519));
                assert_eq!(signers, 5, "five of the seven validators signed");
                assert_eq!(required, 5, "2 * 7 / 3 + 1");
                assert_eq!(total_weight, 7);
                assert!(slashable, "a CometBFT commit is slashable evidence");
            }
            other => panic!("expected a signature-set backing, got {other:?}"),
        }
    }

    #[test]
    fn the_descriptor_declares_protocol_finality_at_depth_one() {
        let descriptor = adapter().descriptor();
        assert_eq!(descriptor.finality_kind, FinalityKind::ProtocolFinality);
        assert_eq!(descriptor.required_depth, 1);
        assert_eq!(descriptor.time_unit, TimeUnit::UnixSeconds);
        assert_eq!(
            descriptor.accepted_evidence_versions,
            vec![EVIDENCE_VERSION]
        );
        assert!(matches!(
            descriptor.trust_model,
            TrustModel::HonestMajority { .. }
        ));
        assert!(adapter().is_classical_only_quorum());
    }

    #[test]
    fn the_profile_counts_the_pinned_set_instead_of_declaring_zero() {
        // `HonestMajority { set_size: 0 }` reads as "trust nobody in
        // particular", which for a commit adapter is meaningless: the number is
        // the one thing a consumer weighing this domain needs. The admitted
        // sample verified against the pin, so its seven validators are the
        // pinned set's seven validators.
        let unpinned_size =
            |adapter: &TendermintFinalityAdapter| match adapter.descriptor().trust_model {
                TrustModel::HonestMajority { set_size } => Some(set_size),
                _ => None,
            };
        assert_eq!(unpinned_size(&adapter()), Some(0));

        let commit = noble_commit();
        let golden = evidence_for(&adapter(), &commit);
        let admitted = adapter().with_golden(golden);
        assert_eq!(unpinned_size(&admitted), Some(7));

        // A sample from another chain does not get to describe this one.
        let mut other_chain = commit;
        other_chain.chain_id = "osmosis-1".to_string();
        other_chain.block_hash = other_chain.header_hash();
        let foreign = adapter().with_golden(evidence_for(&adapter(), &other_chain));
        assert_eq!(unpinned_size(&foreign), Some(0));
    }

    #[test]
    fn the_sign_bytes_are_pinned_to_the_verified_canonical_encoding() {
        let commit = noble_commit();
        let bytes = commit.canonical_vote_bytes(&commit.signatures[0]);
        assert_eq!(hex::encode_upper(&bytes), NOBLE_FIRST_SIGN_BYTES_HEX);
        // A round-0 commit has no round field in its sign bytes, so the
        // encoding is exactly the pinned 109 bytes: one varint length prefix
        // and a 108-byte message. The pinned hex above is the check; the
        // length is asserted too so a future field insertion shows up as a
        // length change rather than only as a hex diff.
        assert_eq!(commit.round, 0);
        assert_eq!(bytes.len(), 109);
        assert_eq!(usize::from(bytes[0]) + 1, bytes.len());
        assert_eq!(&bytes[bytes.len() - 8..], b"\x07noble-1");
    }

    #[test]
    fn the_quorum_threshold_is_two_thirds_plus_one() {
        // (total, threshold) pairs computed by hand from CometBFT's rule.
        let cases = [
            (0u128, 1u128),
            (1, 1),
            (2, 2),
            (3, 3),
            (4, 3),
            (7, 5),
            (10, 7),
            (21, 15),
            (100, 67),
            (180, 121),
        ];
        for (total, expected) in cases {
            assert_eq!(quorum_threshold(total), expected, "total power {total}");
        }
        // Two thirds exactly is not a quorum: a third of the power must be
        // unable to commit, so the threshold is strictly above two thirds.
        assert!(quorum_threshold(3) > 2);
        assert!(quorum_threshold(100) > 66);
    }

    #[test]
    fn a_flipped_signature_byte_is_refused_as_a_crypto_failure() {
        let adapter = adapter();
        let mut commit = noble_commit();
        commit.signatures[0].signature[0] ^= 0x01;
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("a forged signature must not verify");
        assert!(
            matches!(error, AdapterError::Crypto { .. }),
            "expected a crypto refusal, got {error:?}"
        );
    }

    #[test]
    fn dropping_a_signature_drops_below_the_quorum() {
        let adapter = adapter();
        let mut commit = noble_commit();
        commit.signatures.pop();
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("four of seven is below two thirds plus one");
        match error {
            AdapterError::ConsensusRule { rule } => {
                assert!(
                    rule.contains("below the two-thirds-plus-one threshold"),
                    "{rule}"
                );
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_duplicated_signature_does_not_count_twice() {
        let adapter = adapter();
        let mut commit = noble_commit();
        let duplicate = commit.signatures[0].clone();
        commit.signatures.push(duplicate);
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("one validator cannot sign twice in one commit");
        match error {
            AdapterError::ConsensusRule { rule } => {
                assert!(rule.contains("signed twice"), "{rule}");
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_signer_outside_the_supplied_validator_set_is_refused() {
        let adapter = adapter();
        let mut commit = noble_commit();
        commit.signatures[0].address = [0xAB; ADDRESS_LEN];
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("an unknown signer cannot contribute power");
        match error {
            AdapterError::ConsensusRule { rule } => {
                assert!(rule.contains("not in the supplied validator set"), "{rule}");
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_validator_address_that_is_not_the_hash_of_its_key_is_refused() {
        let adapter = adapter();
        let mut commit = noble_commit();
        commit.validators[0].address = [0xCD; ADDRESS_LEN];
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("an address must be bound to its key");
        match error {
            AdapterError::ConsensusRule { rule } => {
                assert!(rule.contains("not SHA256 of its public key"), "{rule}");
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_duplicated_validator_entry_is_refused() {
        let adapter = adapter();
        let mut commit = noble_commit();
        let duplicate = commit.validators[0];
        commit.validators.push(duplicate);
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("a doubled validator entry would double its power");
        match error {
            AdapterError::ConsensusRule { rule } => {
                assert!(rule.contains("appears twice"), "{rule}");
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_commit_from_another_chain_is_refused_even_with_valid_signatures() {
        let adapter = adapter();
        let keyring = keys(4);
        let mut commit = synthetic_commit(&[3, 3, 2, 2], 3);
        commit.chain_id = "osmosis-1".to_string();
        resign(&mut commit, &keyring);
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("another chain's commit is not this chain's finality");
        match error {
            AdapterError::ConsensusRule { rule } => {
                assert!(rule.contains("is not the pinned chain id"), "{rule}");
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_round_is_part_of_what_was_signed() {
        let adapter = adapter();
        let mut commit = synthetic_commit(&[3, 3, 2, 2], 3);
        commit.round = 2;
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("changing the round changes the sign bytes");
        assert!(
            matches!(error, AdapterError::Crypto { .. }),
            "expected a crypto refusal, got {error:?}"
        );
    }

    #[test]
    fn the_block_hash_is_part_of_what_was_signed() {
        let adapter = adapter();
        let mut commit = synthetic_commit(&[3, 3, 2, 2], 3);
        // A header an attacker can seal but not re-sign: change a header field,
        // recompute the header hash into `block_hash`, and leave the signatures
        // where they are. The block id is inside every sign byte, so they fall.
        commit.app_hash = [0x5A; 32];
        commit.block_hash = commit.header_hash();
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("changing the block id changes the sign bytes");
        assert!(
            matches!(error, AdapterError::Crypto { .. }),
            "expected a crypto refusal, got {error:?}"
        );
    }

    #[test]
    fn the_part_set_hash_is_part_of_what_was_signed() {
        let adapter = adapter();
        let mut commit = synthetic_commit(&[3, 3, 2, 2], 3);
        commit.parts_hash = [0x55; 32];
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("the part-set hash is signed, not decoration");
        assert!(
            matches!(error, AdapterError::Crypto { .. }),
            "expected a crypto refusal, got {error:?}"
        );
    }

    #[test]
    fn a_sub_threshold_commit_is_refused_even_with_valid_signatures() {
        let adapter = adapter();
        // Powers 3, 3, 2, 2 total 10, so the threshold is 7. The two signers
        // hold 3 + 3 = 6 power and every one of their signatures is genuine.
        let commit = synthetic_commit(&[3, 3, 2, 2], 2);
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("half the power is not a quorum");
        match error {
            AdapterError::ConsensusRule { rule } => {
                assert!(
                    rule.contains("below the two-thirds-plus-one threshold"),
                    "{rule}"
                );
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_exactly_two_thirds_commit_is_still_refused() {
        let adapter = adapter();
        // Powers 3, 3, 3: total 9, threshold 7. Two signers hold 6 = exactly
        // two thirds, which is not more than two thirds.
        let commit = synthetic_commit(&[3, 3, 3], 2);
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("exactly two thirds cannot commit a block");
        assert!(
            matches!(error, AdapterError::ConsensusRule { .. }),
            "expected a consensus-rule refusal, got {error:?}"
        );
    }

    #[test]
    fn a_state_root_the_payload_does_not_carry_is_a_declaration_mismatch() {
        let adapter = adapter();
        let commit = noble_commit();
        let mut evidence = evidence_for(&adapter, &commit);
        evidence.declared_root = [0x99; 32];
        let error = adapter
            .verify(&evidence, &policy())
            .expect_err("the envelope must not claim a root the payload lacks");
        assert!(
            matches!(
                error,
                AdapterError::DeclarationMismatch {
                    field: "state_root"
                }
            ),
            "expected a state-root declaration mismatch, got {error:?}"
        );
    }

    #[test]
    fn a_height_the_payload_does_not_carry_is_a_declaration_mismatch() {
        let adapter = adapter();
        let commit = noble_commit();
        let mut evidence = evidence_for(&adapter, &commit);
        evidence.declared_height += 1;
        let error = adapter
            .verify(&evidence, &policy())
            .expect_err("the envelope must not claim a height the payload lacks");
        assert!(
            matches!(error, AdapterError::DeclarationMismatch { field: "height" }),
            "expected a height declaration mismatch, got {error:?}"
        );
    }

    #[test]
    fn a_stale_commit_is_refused_when_the_caller_sets_a_max_age() {
        let adapter = adapter();
        let commit = noble_commit();
        let evidence = evidence_for(&adapter, &commit);
        let mut strict = policy();
        strict.max_age = 60;
        strict.now = commit.commit_time + 3_600;
        let error = adapter
            .verify(&evidence, &strict)
            .expect_err("an hour old and a one minute budget");
        assert!(
            matches!(
                error,
                AdapterError::Stale {
                    age: 3_600,
                    max_age: 60
                }
            ),
            "expected a staleness refusal, got {error:?}"
        );
        // The same commit is fresh inside the window.
        strict.now = commit.commit_time + 59;
        assert!(adapter.verify(&evidence, &strict).is_ok());
    }

    #[test]
    fn a_depth_requirement_above_one_is_refused_rather_than_ignored() {
        let adapter = adapter();
        let commit = noble_commit();
        let mut demanding = policy();
        demanding.min_depth = 2;
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &demanding)
            .expect_err("one commit is the depth a commit can give");
        assert!(
            matches!(
                error,
                AdapterError::InsufficientDepth {
                    observed: 1,
                    required: 2
                }
            ),
            "expected an insufficient-depth refusal, got {error:?}"
        );
    }

    #[test]
    fn a_different_network_label_is_refused() {
        let adapter = adapter();
        let commit = noble_commit();
        let mut evidence = evidence_for(&adapter, &commit);
        evidence.network = "cosmoshub".to_string();
        let error = adapter
            .verify(&evidence, &policy())
            .expect_err("one adapter binary must not attest another network");
        assert!(
            matches!(error, AdapterError::WrongAdapter { .. }),
            "expected a wrong-adapter refusal, got {error:?}"
        );
    }

    #[test]
    fn an_unread_evidence_version_is_refused() {
        let adapter = adapter();
        let commit = noble_commit();
        let mut evidence = evidence_for(&adapter, &commit);
        evidence.evidence_version = EVIDENCE_VERSION + 1;
        let error = adapter
            .verify(&evidence, &policy())
            .expect_err("the version is declared, never sniffed");
        assert!(
            matches!(
                error,
                AdapterError::UnsupportedEvidenceVersion {
                    version,
                    ..
                } if version == EVIDENCE_VERSION + 1
            ),
            "expected an unsupported-version refusal, got {error:?}"
        );
    }

    #[test]
    fn another_adapters_evidence_is_refused() {
        let adapter = adapter();
        let commit = noble_commit();
        let mut evidence = evidence_for(&adapter, &commit);
        evidence.adapter = AdapterId::from_name("some-other-adapter");
        let error = adapter
            .verify(&evidence, &policy())
            .expect_err("evidence is addressed to an adapter, and this is not it");
        assert!(
            matches!(error, AdapterError::WrongAdapter { .. }),
            "expected a wrong-adapter refusal, got {error:?}"
        );
    }

    #[test]
    fn a_truncated_payload_is_malformed_not_partially_read() {
        let adapter = adapter();
        let commit = noble_commit();
        let mut evidence = evidence_for(&adapter, &commit);
        evidence.payload.truncate(evidence.payload.len() / 2);
        let error = adapter
            .verify(&evidence, &policy())
            .expect_err("a short read is a refusal");
        assert!(
            matches!(error, AdapterError::Malformed { .. }),
            "expected a malformed refusal, got {error:?}"
        );
    }

    #[test]
    fn a_payload_above_the_cap_is_refused_before_decoding() {
        let adapter = adapter();
        let commit = noble_commit();
        let mut evidence = evidence_for(&adapter, &commit);
        evidence.payload = vec![0u8; MAX_PAYLOAD_BYTES + 1];
        let error = adapter
            .verify(&evidence, &policy())
            .expect_err("an oversized payload is refused before interpretation");
        match error {
            AdapterError::Malformed { reason, .. } => {
                assert!(reason.contains("above the"), "{reason}");
            }
            other => panic!("expected a malformed refusal, got {other:?}"),
        }
    }

    #[test]
    fn zero_power_validators_are_refused() {
        let adapter = adapter();
        let mut commit = noble_commit();
        commit.validators[0].voting_power = 0;
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("a zero-power validator cannot contribute");
        assert!(
            matches!(error, AdapterError::ConsensusRule { .. }),
            "expected a consensus-rule refusal, got {error:?}"
        );
    }

    #[test]
    fn a_wrong_signature_width_is_refused() {
        let adapter = adapter();
        let mut commit = noble_commit();
        commit.signatures[0].signature.truncate(SIGNATURE_LEN - 1);
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("a 63-byte signature is not an Ed25519 signature");
        assert!(
            matches!(error, AdapterError::ConsensusRule { .. }),
            "expected a consensus-rule refusal, got {error:?}"
        );
    }

    #[test]
    fn admission_accepts_the_golden_and_refuses_every_probe() {
        let adapter = adapter();
        let commit = noble_commit();
        let golden = evidence_for(&adapter, &commit);
        let adapter = adapter.with_golden(golden);
        let report = admit(&adapter, &policy());
        assert!(report.golden_verified, "golden refused: {report:?}");
        assert_eq!(report.evidence_version, EVIDENCE_VERSION);
        for (name, outcome) in &report.probes {
            assert!(
                matches!(outcome, ProbeOutcome::Refused { .. }),
                "probe {name:?} was not refused as expected: {outcome:?}"
            );
        }
        assert!(
            report.admitted,
            "admission refused with {} probes: {report:?}",
            report.probes.len()
        );
        // The probe set must actually attack the signature check, not only the
        // envelope: without that, an adapter that never verifies a signature
        // would still pass admission.
        assert!(
            report.probes.len() >= 11,
            "expected the signature-level and quorum-level probes (11+), got {}: {report:?}",
            report.probes.len()
        );
        // Every probe the adapter declares must be a probe it can build from
        // its own golden sample. A probe whose patch does not apply is a probe
        // that proves nothing, and `admit` would still count it as passed.
        for (name, outcome) in &report.probes {
            assert!(
                !matches!(outcome, ProbeOutcome::NotApplicable { .. }),
                "probe {name:?} could not be applied to the golden sample: {outcome:?}"
            );
        }
    }

    /// `field_offsets` must name the bytes it claims to name. This is the test
    /// that keeps the three quorum probes honest: an offset that drifts by one
    /// still "applies" and still produces a refusal - just of something else.
    #[test]
    fn field_offsets_point_at_the_fields_they_name() {
        let commit = synthetic_commit(&[10, 10, 10], 3);
        let payload = commit.encode().expect("payload encodes");
        let offsets = commit.field_offsets();

        // validators length prefix reads back as the validator count.
        let declared = u64::from_le_bytes(
            payload[offsets.validators_len_at..offsets.validators_len_at + 8]
                .try_into()
                .expect("8 bytes"),
        );
        assert_eq!(declared as usize, commit.validators.len());

        // The first validator's power reads back as that validator's power.
        let at = offsets.first_validator_power_at.expect("a first validator");
        let power = u64::from_le_bytes(payload[at..at + 8].try_into().expect("8 bytes"));
        assert_eq!(power, commit.validators[0].voting_power);

        // The first signature's address reads back as that signer's address.
        let at = offsets
            .first_signature_address_at
            .expect("a first signature");
        assert_eq!(
            &payload[at..at + ADDRESS_LEN],
            &commit.signatures[0].address
        );

        // The signature length prefix reads back as the signature width.
        let at = offsets.first_signature_len_at.expect("a first signature");
        let len = u64::from_le_bytes(payload[at..at + 8].try_into().expect("8 bytes"));
        assert_eq!(len as usize, commit.signatures[0].signature.len());
    }

    /// The three quorum-level attacks must be refused by the adapter itself,
    /// not only counted as malformed by the decoder. Each payload is built by
    /// patching the encoded bytes at a derived offset, so this test fails if
    /// either the check or the offset regresses.
    #[test]
    fn quorum_level_faults_are_refused_by_the_adapter() {
        let adapter = adapter();
        let keyring = keys(4);
        let mut commit = synthetic_commit(&[10, 10, 10, 10], 4);
        // Powers 10,10,10,10 -> threshold 2*40/3+1 = 27; three signers reach
        // 30, so a duplicated entry or signature would be enough to pass if
        // the adapter counted what it was handed.
        //
        // The freshness window is computed from the commit's own time, not
        // from `policy()`'s fixed `now`: a synthetic commit is dated in 2023
        // and `policy()` in 2026, so the staleness rule would refuse the
        // *untouched* commit and every probe would "pass" for the wrong
        // reason. A test that cannot show the clean payload being accepted
        // proves nothing about the corrupted ones.
        resign(&mut commit, &keyring);
        let untouched = evidence_for(&adapter, &commit);
        let mut fresh = policy();
        fresh.now = commit.commit_time;
        let clean = adapter.verify(&untouched, &fresh);
        assert!(
            clean.is_ok(),
            "the untouched commit must verify before it is corrupted: {clean:?}"
        );

        let offsets = commit.field_offsets();
        let payload = commit.encode().expect("payload encodes");

        // A. zero power on the first validator
        let at = offsets.first_validator_power_at.expect("a first validator");
        let mut corrupted = untouched.clone();
        corrupted.payload[at..at + 8].copy_from_slice(&0u64.to_le_bytes());
        let error = adapter
            .verify(&corrupted, &fresh)
            .expect_err("a zero-power validator cannot carry a quorum");
        assert!(
            matches!(error, AdapterError::ConsensusRule { .. }),
            "{error:?}"
        );

        // B. duplicated validator entry
        let entry = ADDRESS_LEN + PUBLIC_KEY_LEN + 8;
        let first_start = offsets.validators_len_at + 8;
        let mut corrupted = untouched.clone();
        corrupted.payload[first_start + entry..first_start + 2 * entry]
            .copy_from_slice(&payload[first_start..first_start + entry]);
        let error = adapter
            .verify(&corrupted, &fresh)
            .expect_err("one key cannot hold two seats");
        assert!(
            matches!(error, AdapterError::ConsensusRule { .. }),
            "{error:?}"
        );

        // C. duplicated signature
        let first_at = offsets
            .first_signature_address_at
            .expect("a first signature");
        let len_at = offsets.first_signature_len_at.expect("a first signature");
        let sig_len = commit.signatures[0].signature.len();
        let end = len_at + 8 + sig_len;
        let second = first_at + (ADDRESS_LEN + 8 + 4 + 8 + sig_len);
        let mut corrupted = untouched;
        corrupted.payload[second..second + (end - first_at)]
            .copy_from_slice(&payload[first_at..end]);
        let error = adapter
            .verify(&corrupted, &fresh)
            .expect_err("one validator cannot sign twice");
        assert!(
            matches!(error, AdapterError::ConsensusRule { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_commit_signed_by_an_unpinned_key_is_refused() {
        let adapter = adapter();
        // The evidence's own keys are honest, the addresses bind, the quorum is
        // met - but the chain id says this is not the pinned chain's commit.
        let keyring = keys(4);
        let mut commit = synthetic_commit(&[1, 1, 1, 1], 3);
        commit.chain_id = "noble-2".to_string();
        resign(&mut commit, &keyring);
        let error = adapter
            .verify(&evidence_for(&adapter, &commit), &policy())
            .expect_err("a different chain id is a different chain");
        assert!(
            matches!(error, AdapterError::ConsensusRule { .. }),
            "expected a consensus-rule refusal, got {error:?}"
        );
    }

    #[test]
    fn consensus_pinned_tendermint_refuses_self_signed_validator_set_forged_app_hash_and_stale_clock_spoof(
    ) {
        // 1. Pinned Noble validator set refuses an attacker's self-signed
        //    validator set even when `chain_id == "noble-1"` and 3/4 quorum holds.
        let honest_noble = noble_commit();
        let pinned_hash = validator_set_commitment(&honest_noble.validators);
        let pinned = TendermintFinalityAdapter::new_pinned("noble", "noble-1", Some(pinned_hash));

        let attacker_keys = keys(4);
        let mut forged = synthetic_commit(&[1, 1, 1, 1], 3);
        forged.chain_id = "noble-1".to_string();
        forged.app_hash = forged.block_hash;
        resign(&mut forged, &attacker_keys);
        let err = pinned
            .verify(&evidence_for(&pinned, &forged), &policy())
            .expect_err("self-generated validator set must be refused under consensus pin");
        assert!(matches!(err, AdapterError::ConsensusRule { .. }));

        // 2. The header is recomputed, so the app hash is no longer an
        //    unsigned claim: the genuine commit attests it directly.
        let att = pinned
            .verify(&evidence_for(&pinned, &honest_noble), &policy())
            .expect("the genuine pinned Noble commit verifies");
        assert_eq!(att.state_root, honest_noble.app_hash);
        assert_eq!(att.attested_block_hash, Some(honest_noble.block_hash));

        // 2b. Swapping the app hash while leaving the rest of the header alone
        //     breaks the header hash, which no longer matches the block id the
        //     validators signed. That is the refusal this adapter wants: the
        //     substitution is not "trusted", it is impossible.
        let mut swapped_app = honest_noble.clone();
        swapped_app.app_hash = [0xde; 32];
        let err = pinned
            .verify(&evidence_for(&pinned, &swapped_app), &policy())
            .expect_err("a swapped app hash must not survive the header hash");
        match err {
            AdapterError::ConsensusRule { rule } => {
                assert!(rule.contains("the header hashes to"), "{rule}");
            }
            other => panic!("expected a consensus-rule refusal, got {other:?}"),
        }

        // 3. Rewriting `commit_time` is refused for the same reason: it is a
        //    leaf of the signed header. The stake-weighted median check below
        //    stays as belt and braces for a payload that re-seals and re-signs
        //    an entire header - which is a different block, not a lie about
        //    this one.
        let mut spoofed_time = honest_noble.clone();
        spoofed_time.commit_time += 86_400;
        let err = adapter()
            .verify(&evidence_for(&adapter(), &spoofed_time), &policy())
            .expect_err("spoofed commit_time must fail the header hash");
        assert!(matches!(err, AdapterError::ConsensusRule { .. }));

        let mut future_policy = policy();
        future_policy.max_age = 300;
        future_policy.now = honest_noble
            .commit_time
            .saturating_sub(MAX_FUTURE_SECONDS + 60);
        let err = adapter()
            .verify(&evidence_for(&adapter(), &honest_noble), &future_policy)
            .expect_err("far-future commit must fail closed under max_age");
        assert!(matches!(err, AdapterError::ConsensusRule { .. }));
    }

    // -------------------------------------------------------------------
    // Registration, admission, and the bridge
    // -------------------------------------------------------------------
    //
    // The tests above prove the adapter reads a commit correctly. They do not
    // prove the family is reachable from the production doors: that a
    // permissionless registrant can register it, that admission runs its probe
    // suite, that the stored spec rebuilds an adapter which still verifies, and
    // that the bridge finalizes a commitment whose roots the attestation binds.
    // The Bitcoin SPV family has that integration; this one did not. These are
    // it, and the golden sample is the same real `noble-1` commit.

    use crate::cross_domain::external::{
        decode_external_evidence, encode_external_evidence, AdapterSpec, IntakeState,
        RegistrationRequest, VersionPolicy, EXTERNAL_DOMAIN_FINALITY_ADAPTER,
    };
    use crate::domain::finality_adapter::{DomainFinalityAdapter, FinalityStatus};
    use crate::domain::types::{
        ConsensusDomain, ConsensusKind, DomainCommitment, DomainStatus, RootScheme,
    };

    /// A commit a consensus-pinned registration can admit: the pinned adapter
    /// binds the validator-signed `block_hash`, so `app_hash` must equal it.
    fn pinned_golden_commit() -> TendermintCommitEvidence {
        // All three sign: two of three is 10 of 15, below the +2/3+1 threshold
        // of 11, so a two-signer golden would be refused for the wrong reason.
        //
        // The commit is already sealed: `synthetic_commit` sets `block_hash` to
        // the header's own hash. It used to be overwritten here with
        // `commit.app_hash = commit.block_hash`, which was the old (wrong) rule:
        // `app_hash` is a header field, not the block id, and a payload that
        // asserts otherwise is a payload whose header does not hash to the block
        // the validators signed. That is refused now, so the fixture is real.
        synthetic_commit(&[5, 5, 5], 3)
    }

    fn registration_request(set_hash: [u8; 32]) -> RegistrationRequest {
        let adapter = adapter();
        let golden = evidence_for(&adapter, &pinned_golden_commit());
        let economics = IntakeState::conservative_economics(1_000_000);
        RegistrationRequest {
            spec: AdapterSpec::TendermintCommit {
                network: "noble".to_string(),
                chain_id: "noble-1".to_string(),
                validator_set_hash: Some(set_hash),
            },
            policy: admission_policy(),
            economics,
            // The evidence version this adapter reads, not a literal: the
            // payload carries the header now, so it is version 2 and a policy
            // that says 1 refuses the golden as an unread format.
            versions: VersionPolicy::single(adapter.descriptor().id, EVIDENCE_VERSION, 0),
            bond_atoms: economics.required_bond_atoms(),
            poster: Address([9u8; 32]),
            golden,
        }
    }

    fn pinned_intake(commit: &TendermintCommitEvidence) -> IntakeState {
        let mut state = IntakeState::new();
        state.pin_tendermint_anchor(
            "noble",
            PinnedTendermintAnchor {
                chain_id: commit.chain_id.clone(),
                validator_set_hash: validator_set_commitment(&commit.validators),
            },
        );
        state
    }

    /// The clock admission measures freshness against. The golden commit is
    /// from 2026, so a registration must supply a `now` at or after its
    /// `commit_time`, exactly as `IntakeState::submit_evidence` does with the
    /// live clock. A frozen 2026-11-04 would make the golden stale and refuse
    /// it for the wrong reason.
    fn admission_policy() -> VerificationPolicy {
        let mut policy = policy();
        // Just after the synthetic commit's own `commit_time` (1_700_000_000),
        // so the golden is neither stale nor in the future.
        policy.now = 1_700_000_100;
        policy
    }

    /// A pinned Tendermint domain registers, passes admission, and the stored
    /// spec rebuilds an adapter that still verifies the golden.
    #[test]
    fn a_tendermint_domain_registers_and_passes_admission() {
        let commit = pinned_golden_commit();
        let mut state = pinned_intake(&commit);
        let key = state
            .register_domain(
                registration_request(validator_set_commitment(&commit.validators)),
                None,
            )
            .expect("a pinned Tendermint domain registers end to end");
        let entry = state.entries.get(&key).expect("entry is stored");
        assert!(entry.admission.admitted, "report: {:?}", entry.admission);
        assert!(entry.admission.golden_verified);

        let rebuilt = entry.spec.build(None, Some(entry.golden.clone()));
        assert!(rebuilt.verify(&entry.golden, &entry.policy).is_ok());
    }

    #[test]
    fn anchor_contract_refuses_standalone_tendermint() {
        let standalone = TendermintFinalityAdapter::new("fixture", "fixture-1");
        assert!(
            !standalone.has_pinned_trust_anchor(),
            "network and chain labels are identity, not a trust anchor"
        );
    }

    #[test]
    fn anchor_contract_refuses_era_only_tendermint() {
        let era_only = TendermintFinalityAdapter::new_pinned("fixture", "fixture-1", None)
            .with_trusted_era(TendermintEraAnchor {
                pinned_height: 10,
                pinned_time_secs: 100,
                params: TendermintLightParams::standard_for_unbonding(300)
                    .expect("valid light-client parameters"),
            });
        assert!(
            !era_only.has_pinned_trust_anchor(),
            "an era bounds a validator-set pin but cannot replace one"
        );
    }

    #[test]
    fn anchor_contract_accepts_validator_set_pinned_tendermint() {
        let pinned = TendermintFinalityAdapter::new_pinned("fixture", "fixture-1", Some([1u8; 32]));
        assert!(pinned.has_pinned_trust_anchor());
    }

    /// A registration without a governance-pinned validator set is refused at
    /// the door: the chain id alone does not stop an attacker self-signing a
    /// commit with freshly generated keys.
    #[test]
    fn an_unpinned_tendermint_validator_set_is_refused_at_registration() {
        let mut state = IntakeState::new();
        let commit = pinned_golden_commit();
        assert!(matches!(
            state.register_domain(
                registration_request(validator_set_commitment(&commit.validators)),
                None,
            ),
            Err(crate::cross_domain::external::IntakeError::CommitteeNotPinned)
        ));
    }

    /// A registration whose pinned set hash disagrees with the governance
    /// anchor is refused, so a registrant cannot name its own set.
    #[test]
    fn a_tendermint_set_hash_that_disagrees_with_the_anchor_is_refused() {
        let commit = pinned_golden_commit();
        let mut state = pinned_intake(&commit);
        let mut wrong = validator_set_commitment(&commit.validators);
        wrong[0] ^= 0xff;
        assert!(matches!(
            state.register_domain(registration_request(wrong), None),
            Err(crate::cross_domain::external::IntakeError::CommitteeNotPinned)
        ));
    }

    /// The bridge finalizes a commitment built from the attestation's own
    /// roots, and a corrupted signature does not reach consensus.
    #[test]
    fn the_bridge_finalizes_a_tendermint_commitment() {
        let commit = noble_commit();
        let adapter = TendermintFinalityAdapter::new_pinned(
            "noble",
            "noble-1",
            Some(validator_set_commitment(&commit.validators)),
        );
        let evidence = evidence_for(&adapter, &commit);
        let attestation = adapter
            .verify(&evidence, &policy())
            .expect("the real noble commit verifies");
        let proof = encode_external_evidence(&evidence).expect("evidence encodes");

        let domain = ConsensusDomain {
            id: 8,
            kind: ConsensusKind::Custom("tendermint-bft".to_string()),
            status: DomainStatus::Active,
            domain_chain_id: 88,
            operator: Some(Address([4u8; 32])),
            operator_bond: 1_000_000,
            config_hash: [0; 32],
            validator_set_hash: [0; 32],
            finality_adapter: EXTERNAL_DOMAIN_FINALITY_ADAPTER.to_string(),
            min_confirmations: 1,
            bridge_enabled: true,
            block_hash_scheme: RootScheme::Sha256,
            state_root_scheme: RootScheme::Sha256,
            tx_root_scheme: RootScheme::Sha256,
            last_committed_height: commit.height,
            last_committed_hash: commit.block_hash,
            pow_parameters: None,
            zk_program_allowlist: Vec::new(),
            plugin_code_hash: None,
            genesis_state_root: [0; 32],
        };
        let commitment = DomainCommitment {
            domain_id: 8,
            domain_height: attestation.height,
            // The attestation's `state_root` is the app hash and its
            // `attested_block_hash` is the block hash, so each commitment field
            // takes the value the adapter actually attests.
            domain_block_hash: attestation
                .attested_block_hash
                .unwrap_or(attestation.state_root),
            parent_domain_block_hash: [0; 32],
            state_root: attestation.state_root,
            tx_root: [0; 32],
            event_root: [0; 32],
            finality_proof_hash: crate::domain::hash_finality_proof(&proof).expect("hashes"),
            consensus_kind: domain.kind.clone(),
            validator_set_hash: [0; 32],
            timestamp_ms: 0,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };

        let decoded = decode_external_evidence(&proof).expect("carrier round trips");
        assert_eq!(decoded, evidence);
        let bridge = crate::cross_domain::external::ExternalDomainFinalityBridge::new(
            Box::new(adapter),
            policy(),
        );
        assert_eq!(
            bridge
                .verify_finality(&domain, &commitment, &proof)
                .expect("the bridge finalizes the commit"),
            FinalityStatus::Finalized
        );

        // A forged signature must not finalize: the bridge reads the same
        // adapter, so the crypto refusal surfaces as an error rather than a
        // commitment anchored on a signature nobody made.
        let mut forged = evidence;
        let offsets = commit.field_offsets();
        if let Some(at) = offsets.first_signature_len_at {
            let start = at + 8;
            if let Some(byte) = forged.payload.get_mut(start) {
                *byte ^= 0xff;
            }
        }
        let forged_proof = encode_external_evidence(&forged).expect("forged encodes");
        // The commitment binds the forged bytes, so the refusal is the
        // signature's and not the proof-hash check's.
        let mut forged_commitment = commitment.clone();
        forged_commitment.finality_proof_hash =
            crate::domain::hash_finality_proof(&forged_proof).expect("hashes");
        let result = bridge.verify_finality(&domain, &forged_commitment, &forged_proof);
        assert!(
            result.is_err(),
            "a forged signature must not finalize: {result:?}"
        );
        // Unbound bytes are refused by the proof-hash check.
        assert!(!matches!(
            bridge.verify_finality(&domain, &commitment, &forged_proof),
            Ok(FinalityStatus::Finalized)
        ));
    }

    fn build_rfc6962_tree_and_proof(
        leaves: &[Vec<u8>],
        target_idx: usize,
    ) -> ([u8; 32], Rfc6962Proof) {
        fn rec(slice: &[Vec<u8>], idx: Option<usize>, aunts: &mut Vec<[u8; 32]>) -> [u8; 32] {
            if slice.len() == 1 {
                return rfc6962_leaf_hash(&slice[0]);
            }
            let k = rfc6962_split_point(slice.len());
            let (left_s, right_s) = slice.split_at(k);
            match idx {
                Some(i) if i < k => {
                    let l = rec(left_s, Some(i), aunts);
                    let r = rec(right_s, None, aunts);
                    aunts.push(r);
                    rfc6962_inner_hash(&l, &r)
                }
                Some(i) => {
                    let l = rec(left_s, None, aunts);
                    let r = rec(right_s, Some(i - k), aunts);
                    aunts.push(l);
                    rfc6962_inner_hash(&l, &r)
                }
                None => {
                    let l = rec(left_s, None, aunts);
                    let r = rec(right_s, None, aunts);
                    rfc6962_inner_hash(&l, &r)
                }
            }
        }
        let mut aunts = Vec::new();
        let root = rec(leaves, Some(target_idx), &mut aunts);
        (
            root,
            Rfc6962Proof {
                index: target_idx,
                total: leaves.len(),
                aunts,
            },
        )
    }

    #[test]
    fn tendermint_skipping_light_client_verifies_rotation_and_rfc6962_app_hash_and_refuses_forgery()
    {
        use crate::crypto::primitives::KeyPair;

        let chain_id = "cosmoshub-4";
        let keys: Vec<KeyPair> = (0..6).map(|_| KeyPair::generate().expect("kp")).collect();
        let make_val = |kp: &KeyPair, power: u64| {
            let public_key = kp.public_key_bytes();
            TendermintValidator {
                address: validator_address_of(&public_key),
                public_key,
                voting_power: power,
            }
        };

        // Trusted validator set at height 100: keys[0..4], 100 power each (total 400).
        let trusted_vals = vec![
            make_val(&keys[0], 100),
            make_val(&keys[1], 100),
            make_val(&keys[2], 100),
            make_val(&keys[3], 100),
        ];
        // Rotated validator set at non-adjacent height 250: keys[0], keys[1] stay (200/400 = 50% > 1/3),
        // keys[4], keys[5] join (total target power 400; keys[0,1,4] sign = 300 >= 267).
        let target_vals = vec![
            make_val(&keys[0], 100),
            make_val(&keys[1], 100),
            make_val(&keys[4], 100),
            make_val(&keys[5], 100),
        ];
        let next_vals_hash = [0x77; 32];
        let app_hash = [0x99; 32];
        let parts_hash = [0x55; 32];
        let vote_ts = 1_750_010_000i64;
        let target_validators_hash = validator_set_hash(&target_vals);
        let proposer = validator_address_of(&keys[0].public_key_bytes());

        // Construct canonical 14-leaf CometBFT Header RFC-6962 tree so BOTH
        // `commit.header_hash() == block_hash` AND individual RFC-6962 field
        // openings for `app_hash` (10) and `next_validators_hash` (8) hold.
        let mut version_leaf = Vec::new();
        put_scalar(&mut version_leaf, 1, 1);
        let mut ts_leaf = Vec::new();
        put_scalar(&mut ts_leaf, 1, vote_ts as u64);
        let mut last_ps = Vec::new();
        put_scalar(&mut last_ps, 1, 1);
        put_bytes(&mut last_ps, 2, &[0x22; 32]);
        let mut last_bid = Vec::new();
        put_bytes(&mut last_bid, 1, &[0x11; 32]);
        put_bytes(&mut last_bid, 2, &last_ps);
        let header_leaves = vec![
            version_leaf,
            proto_string_value(chain_id),
            proto_int64_value(250),
            ts_leaf,
            last_bid,
            proto_bytes_value(&[0x33; 32]),
            proto_bytes_value(&[0x44; 32]),
            proto_bytes_value(&target_validators_hash),
            proto_bytes_value(&next_vals_hash),
            proto_bytes_value(&[0x66; 32]),
            proto_bytes_value(&app_hash),
            proto_bytes_value(&[0x88; 32]),
            proto_bytes_value(&[0xaa; 32]),
            proto_bytes_value(&proposer),
        ];
        let (block_hash, app_proof) =
            build_rfc6962_tree_and_proof(&header_leaves, COMETBFT_HEADER_APP_HASH_INDEX);
        let (block_hash_chk, next_proof) =
            build_rfc6962_tree_and_proof(&header_leaves, COMETBFT_HEADER_NEXT_VALIDATORS_INDEX);
        assert_eq!(block_hash, block_hash_chk);

        let sign_commit = |signer_indices: &[usize]| -> TendermintCommitEvidence {
            let signatures = signer_indices
                .iter()
                .map(|&idx| {
                    let msg = vote_sign_bytes(
                        chain_id,
                        250,
                        0,
                        &block_hash,
                        1,
                        &parts_hash,
                        (vote_ts, 0),
                    );
                    let pk = keys[idx].public_key_bytes();
                    TendermintSignature {
                        address: validator_address_of(&pk),
                        timestamp_seconds: vote_ts,
                        timestamp_nanos: 0,
                        signature: keys[idx].sign(&msg).to_vec(),
                    }
                })
                .collect();
            let ev = TendermintCommitEvidence {
                chain_id: chain_id.to_string(),
                height: 250,
                round: 0,
                block_hash,
                parts_total: 1,
                parts_hash,
                version_block: 1,
                last_block_hash: [0x11; 32],
                last_parts_total: 1,
                last_parts_hash: [0x22; 32],
                last_commit_hash: [0x33; 32],
                data_hash: [0x44; 32],
                validators_hash: target_validators_hash,
                next_validators_hash: next_vals_hash,
                consensus_hash: [0x66; 32],
                app_hash,
                last_results_hash: [0x88; 32],
                evidence_hash: [0xaa; 32],
                proposer_address: proposer,
                commit_time: vote_ts as u64,
                commit_time_nanos: 0,
                validators: target_vals.clone(),
                signatures,
            };
            assert_eq!(ev.header_hash(), block_hash);
            ev
        };

        let trusted = TrustedTendermintState {
            chain_id: chain_id.to_string(),
            height: 100,
            time_secs: 1_750_000_000,
            trusting_period_secs: 86_400,
            validators: trusted_vals,
            next_validators_hash: [0x12; 32],
        };
        let valid_skip = sign_commit(&[0, 1, 4]);
        let verified = verify_skipping_commit(
            &trusted,
            &valid_skip,
            Some(&app_proof),
            Some((next_vals_hash, &next_proof)),
            1_750_010_010,
        )
        .expect("50% trusted overlap + 75% target quorum + RFC-6962 proofs verify");
        assert_eq!(verified.height, 250);
        assert_eq!(verified.app_hash, app_hash);
        assert_eq!(verified.next_validators_hash, Some(next_vals_hash));
        assert_eq!(verified.trusted_overlap_power, 200);
        assert_eq!(verified.target_signed_power, 300);

        // 1. Forgery: signers [0, 4, 5] reach 300/400 (75% > 2/3) of target set,
        //    but only 100/400 (25% <= 1/3) of trusted set -> refused!
        let low_overlap = sign_commit(&[0, 4, 5]);
        assert!(matches!(
            verify_skipping_commit(
                &trusted,
                &low_overlap,
                Some(&app_proof),
                None,
                1_750_010_010
            ),
            Err(AdapterError::ConsensusRule { .. })
        ));

        // 2. Forgery: substituted app_hash fails RFC-6962 header proof against signed block_hash.
        let mut forged_app = valid_skip.clone();
        forged_app.app_hash = [0xEE; 32];
        assert!(matches!(
            verify_skipping_commit(&trusted, &forged_app, Some(&app_proof), None, 1_750_010_010),
            Err(AdapterError::ConsensusRule { .. })
        ));

        // 3. Expired trusting period must fail closed with AdapterError::Stale.
        assert!(matches!(
            verify_skipping_commit(&trusted, &valid_skip, Some(&app_proof), None, 1_750_100_000),
            Err(AdapterError::Stale { .. })
        ));
    }

    fn build_signed_tm_commit(
        chain_id: &str,
        height: u64,
        commit_time: u64,
        app_hash: [u8; 32],
        next_validators_hash: [u8; 32],
        val_keys: &[(&crate::crypto::primitives::KeyPair, u64)],
        signer_positions: &[usize],
    ) -> TendermintCommitEvidence {
        let validators: Vec<TendermintValidator> = val_keys
            .iter()
            .map(|(kp, power)| {
                let pk = kp.public_key_bytes();
                TendermintValidator {
                    address: validator_address_of(&pk),
                    public_key: pk,
                    voting_power: *power,
                }
            })
            .collect();
        let validators_hash = validator_set_hash(&validators);
        let proposer_address = validators[0].address;
        let parts_hash = Sha256::digest(app_hash).into();
        let mut commit = TendermintCommitEvidence {
            chain_id: chain_id.to_string(),
            height,
            round: 0,
            block_hash: [0u8; 32],
            parts_total: 1,
            parts_hash,
            version_block: 11,
            last_block_hash: [0x11; 32],
            last_parts_total: 1,
            last_parts_hash: [0x22; 32],
            last_commit_hash: [0x33; 32],
            data_hash: [0x44; 32],
            validators_hash,
            next_validators_hash,
            consensus_hash: [0x66; 32],
            app_hash,
            last_results_hash: [0x88; 32],
            evidence_hash: [0xaa; 32],
            proposer_address,
            commit_time,
            commit_time_nanos: 0,
            validators,
            signatures: Vec::new(),
        };
        commit.block_hash = commit.header_hash();
        let ts_i64 = i64::try_from(commit_time).expect("ts");
        commit.signatures = signer_positions
            .iter()
            .map(|&pos| {
                let (kp, _) = val_keys[pos];
                let pk = kp.public_key_bytes();
                let msg = vote_sign_bytes(
                    chain_id,
                    height,
                    0,
                    &commit.block_hash,
                    1,
                    &parts_hash,
                    (ts_i64, 0),
                );
                TendermintSignature {
                    address: validator_address_of(&pk),
                    timestamp_seconds: ts_i64,
                    timestamp_nanos: 0,
                    signature: kp.sign(&msg).to_vec(),
                }
            })
            .collect();
        commit
    }

    #[test]
    fn skipping_commit_refuses_sybil_validator_injection_against_signed_header() {
        use crate::crypto::primitives::KeyPair;

        let chain_id = "cosmoshub-sybil-probe-1";
        let honest: Vec<KeyPair> = (1u8..=4)
            .map(|s| KeyPair::from_seed(&[s; 32]).expect("key"))
            .collect();
        let sybil = KeyPair::from_seed(&[0xFA; 32]).expect("sybil");

        let honest_pairs: Vec<(&KeyPair, u64)> = honest.iter().map(|k| (k, 100)).collect();
        let real_commit = build_signed_tm_commit(
            chain_id,
            250,
            1_760_005_000,
            [0xAB; 32],
            validator_set_hash(
                &honest_pairs
                    .iter()
                    .map(|(k, p)| TendermintValidator {
                        address: validator_address_of(&k.public_key_bytes()),
                        public_key: k.public_key_bytes(),
                        voting_power: *p,
                    })
                    .collect::<Vec<_>>(),
            ),
            &honest_pairs,
            &[0, 1, 2],
        );

        let trusted = TrustedTendermintState {
            chain_id: chain_id.to_string(),
            height: 100,
            time_secs: 1_760_000_000,
            trusting_period_secs: 86_400,
            validators: real_commit.validators.clone(),
            next_validators_hash: [0u8; 32],
        };

        // Zero-Byzantine hijack attempt: take TWO genuine honest precommits from
        // `real_commit` (>1/3 trusted overlap = 200/400), swap `validators` for a
        // 10,000-power Sybil key signing the same real `block_hash`, and claim a
        // forged `next_validators_hash`! Must fail closed on `header_hash() != block_hash`.
        let sybil_pk = sybil.public_key_bytes();
        let sybil_val = TendermintValidator {
            address: validator_address_of(&sybil_pk),
            public_key: sybil_pk,
            voting_power: 10_000,
        };
        let sybil_msg = vote_sign_bytes(
            chain_id,
            250,
            0,
            &real_commit.block_hash,
            1,
            &real_commit.parts_hash,
            (1_760_005_000, 0),
        );
        let mut hijacked = real_commit.clone();
        hijacked.validators = vec![
            real_commit.validators[0],
            real_commit.validators[1],
            sybil_val,
        ];
        hijacked.validators_hash = validator_set_hash(&hijacked.validators);
        hijacked.signatures = vec![
            real_commit.signatures[0].clone(),
            real_commit.signatures[1].clone(),
            TendermintSignature {
                address: sybil_val.address,
                timestamp_seconds: 1_760_005_000,
                timestamp_nanos: 0,
                signature: sybil.sign(&sybil_msg).to_vec(),
            },
        ];
        let err = verify_skipping_commit(&trusted, &hijacked, None, None, 1_760_005_010)
            .expect_err("Sybil validator injection onto honest signed block_hash must fail closed");
        assert!(
            matches!(err, AdapterError::ConsensusRule { ref rule } if rule.contains("header_hash")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn ics07_light_client_enforces_unbonding_bound_adjacent_next_set_and_100pct_churn_bisection() {
        use crate::crypto::primitives::KeyPair;

        // trusting_period >= unbonding_period must be refused at the door.
        assert!(TendermintLightParams {
            trusting_period_secs: 1_814_400,
            unbonding_period_secs: 1_814_400,
            max_clock_drift_secs: 60,
            max_height_drift: 1_000,
        }
        .validate()
        .is_err());

        let params = TendermintLightParams::standard_for_unbonding(1_814_400).expect("21d params");
        assert_eq!(params.trusting_period_secs, 1_209_600);

        let chain_id = "ibc-bisect-1";
        let keys: Vec<KeyPair> = (10u8..=21)
            .map(|s| KeyPair::from_seed(&[s; 32]).expect("key"))
            .collect();
        let val_of = |kp: &KeyPair, p: u64| TendermintValidator {
            address: validator_address_of(&kp.public_key_bytes()),
            public_key: kp.public_key_bytes(),
            voting_power: p,
        };

        // H=100: [0,1,2,3] -> H=150: [0,1,4,5] (50% overlap) -> H=200: [4,5,6,7]
        // (0% overlap with H=100! Single skip H=100->H=200 MUST FAIL; 2-step
        // bisection [H=150, H=200] MUST SUCCEED!) -> H=201: [8,9,10,11] (100%
        // instant churn via committed adjacent `next_validators_hash`!).
        let set_100: Vec<(&KeyPair, u64)> = keys[0..4].iter().map(|k| (k, 100)).collect();
        let set_150: Vec<(&KeyPair, u64)> = vec![
            (&keys[0], 100),
            (&keys[1], 100),
            (&keys[4], 100),
            (&keys[5], 100),
        ];
        let set_200: Vec<(&KeyPair, u64)> = keys[4..8].iter().map(|k| (k, 100)).collect();
        let set_201: Vec<(&KeyPair, u64)> = keys[8..12].iter().map(|k| (k, 100)).collect();
        let set_201_hash = validator_set_hash(
            &set_201
                .iter()
                .map(|(k, p)| val_of(k, *p))
                .collect::<Vec<_>>(),
        );

        let c150 = build_signed_tm_commit(
            chain_id,
            150,
            1_770_001_000,
            [0x15; 32],
            [0xAA; 32],
            &set_150,
            &[0, 1, 2],
        );
        let c200 = build_signed_tm_commit(
            chain_id,
            200,
            1_770_002_000,
            [0x20; 32],
            set_201_hash,
            &set_200,
            &[0, 1, 2],
        );
        let c201 = build_signed_tm_commit(
            chain_id,
            201,
            1_770_002_006,
            [0x21; 32],
            [0xBB; 32],
            &set_201,
            &[0, 1, 2],
        );

        let initial = TrustedTendermintState {
            chain_id: chain_id.to_string(),
            height: 100,
            time_secs: 1_770_000_000,
            trusting_period_secs: params.trusting_period_secs,
            validators: set_100.iter().map(|(k, p)| val_of(k, *p)).collect(),
            next_validators_hash: [0x99; 32],
        };
        let mut client =
            TendermintLightClient::new(initial.clone(), [0x01; 32], [0x02; 32], params)
                .expect("client");

        // Direct skip 100 -> 200 has 0% trusted overlap -> refused and state unchanged.
        assert!(client.update(&c200, 1_770_003_000).is_err());
        assert_eq!(client.latest_trusted().height, 100);

        // Atomic 3-step bisection [150, 200, 201] crosses 100% validator turnover cleanly!
        let tip = client
            .verify_bisection(&[c150, c200, c201], 1_770_003_000)
            .expect("bisection + adjacent next_validators_hash transition succeeds");
        assert_eq!(tip.height, 201);
        assert_eq!(tip.app_hash, [0x21; 32]);
        assert_eq!(
            client.consensus_state(201).expect("stored").app_hash,
            [0x21; 32]
        );

        // TendermintFinalityAdapter::with_trusted_era refuses height leaps past max_height_drift.
        let set_100_hash = validator_set_hash(&initial.validators);
        let far_commit = build_signed_tm_commit(
            chain_id,
            100 + MAX_HEIGHT_DRIFT + 1,
            1_770_005_000,
            [0xFA; 32],
            [0xFB; 32],
            &set_100,
            &[0, 1, 2],
        );
        let era_adapter =
            TendermintFinalityAdapter::new_pinned("test", chain_id, Some(set_100_hash))
                .with_trusted_era(TendermintEraAnchor {
                    pinned_height: 100,
                    pinned_time_secs: 1_770_000_000,
                    params,
                });
        let raw_ev = RawConsensusEvidence {
            adapter: era_adapter.descriptor().id,
            evidence_version: EVIDENCE_VERSION,
            network: "test".to_string(),
            payload: far_commit.encode().expect("encode"),
            declared_height: far_commit.height,
            declared_root: far_commit.app_hash,
            submitter: Address([1u8; 32]),
        };
        let pol = VerificationPolicy {
            min_depth: 1,
            require_declared_match: true,
            max_age: 0,
            now: 1_770_005_010,
            require_slashable: false,
        };
        let leap_err = era_adapter
            .verify(&raw_ev, &pol)
            .expect_err("height leap past MAX_HEIGHT_DRIFT must fail closed");
        assert!(matches!(
            leap_err,
            AdapterError::ConsensusRule { ref rule } if rule.contains("pinned era")
        ));
    }

    #[test]
    fn ics07_misbehaviour_detects_double_sign_time_violation_and_lunatic_and_freezes_client() {
        use crate::crypto::primitives::KeyPair;

        let chain_id = "ibc-slash-1";
        let keys: Vec<KeyPair> = (30u8..=34)
            .map(|s| KeyPair::from_seed(&[s; 32]).expect("key"))
            .collect();
        let set: Vec<(&KeyPair, u64)> = keys[0..4].iter().map(|k| (k, 100)).collect();
        let vals: Vec<TendermintValidator> = set
            .iter()
            .map(|(k, p)| TendermintValidator {
                address: validator_address_of(&k.public_key_bytes()),
                public_key: k.public_key_bytes(),
                voting_power: *p,
            })
            .collect();
        let set_hash = validator_set_hash(&vals);
        let params = TendermintLightParams::standard_for_unbonding(1_814_400).expect("params");
        let trusted = TrustedTendermintState {
            chain_id: chain_id.to_string(),
            height: 500,
            time_secs: 1_780_000_000,
            trusting_period_secs: params.trusting_period_secs,
            validators: vals.clone(),
            next_validators_hash: set_hash,
        };

        // 1. Same-height double-sign equivocation: [0,1,2] sign A, [1,2,3] sign B ->
        //    ONLY double-signers [1,2] are blamed; honest [0] and [3] are untouched!
        let fork_a = build_signed_tm_commit(
            chain_id,
            510,
            1_780_000_600,
            [0xA1; 32],
            set_hash,
            &set,
            &[0, 1, 2],
        );
        let fork_b = build_signed_tm_commit(
            chain_id,
            510,
            1_780_000_600,
            [0xB2; 32],
            set_hash,
            &set,
            &[1, 2, 3],
        );
        let mut client =
            TendermintLightClient::new(trusted.clone(), [0x50; 32], [0x51; 32], params).unwrap();
        let eq = client
            .submit_misbehaviour(
                &TendermintMisbehaviour {
                    header_1: fork_a.clone(),
                    header_2: Some(fork_b),
                },
                1_780_001_000,
            )
            .expect("double-sign freezes client");
        assert_eq!(eq.kind, TendermintMisbehaviourKind::DoubleSignEquivocation);
        let culprit_addrs: Vec<[u8; 20]> = eq.culprits.iter().map(|v| v.address).collect();
        assert_eq!(culprit_addrs.len(), 2);
        assert!(culprit_addrs.contains(&vals[1].address));
        assert!(culprit_addrs.contains(&vals[2].address));
        assert!(!culprit_addrs.contains(&vals[0].address));
        assert!(!culprit_addrs.contains(&vals[3].address));
        assert_eq!(eq.culprit_trusted_power, 200);
        assert!(client.is_frozen());
        // Frozen client permanently rejects all subsequent header updates.
        assert!(client.update(&fork_a, 1_780_001_000).is_err());

        // 2. BFT time monotonicity violation: h=520 has t=900, h=525 has t=800 (< 900).
        let t_hi = build_signed_tm_commit(
            chain_id,
            520,
            1_780_000_900,
            [0xC1; 32],
            set_hash,
            &set,
            &[0, 1, 2],
        );
        let t_lo = build_signed_tm_commit(
            chain_id,
            525,
            1_780_000_800,
            [0xC2; 32],
            set_hash,
            &set,
            &[0, 2, 3],
        );
        let tv = verify_tendermint_misbehaviour(
            &trusted,
            &params,
            &TendermintMisbehaviour {
                header_1: t_hi,
                header_2: Some(t_lo),
            },
            1_780_001_000,
        )
        .expect("BFT time violation detected");
        assert_eq!(tv.kind, TendermintMisbehaviourKind::BftTimeViolation);
        assert_eq!(tv.culprits.len(), 2);

        // Two blocks inside one second are an honest chain, whatever votes the
        // submitter picks to carry.
        let fast = |height: u64, nanos: u32, signers: &[usize]| {
            let mut c = build_signed_tm_commit(
                chain_id,
                height,
                1_780_000_900,
                [0xC3; 32],
                set_hash,
                &set,
                signers,
            );
            c.commit_time_nanos = nanos;
            c.block_hash = c.header_hash();
            for (index, late) in signers.iter().zip([3i64, 3, 0]) {
                let at = c
                    .signatures
                    .iter()
                    .position(|s| s.address == vals[*index].address)
                    .expect("signed");
                c.signatures[at].timestamp_seconds += late;
                let bytes = c.canonical_vote_bytes(&c.signatures[at]);
                c.signatures[at].signature = keys[*index].sign(&bytes).to_vec();
            }
            c
        };
        let honest = verify_tendermint_misbehaviour(
            &trusted,
            &params,
            &TendermintMisbehaviour {
                header_1: fast(530, 100, &[0, 1, 2]),
                header_2: Some(fast(531, 400_000_100, &[3, 2, 1])),
            },
            1_780_001_000,
        );
        assert!(
            matches!(honest, Err(AdapterError::ConsensusRule { ref rule }) if rule.contains("respect BFT time")),
            "{honest:?}"
        );

        // 3. Lunatic header at `trusted.height + 1 = 501`: [0, 1] (>1/3 trusted)
        //    collude with attacker key[4] to sign a validator set contradicting `trusted.next_validators_hash`.
        let lunatic_set: Vec<(&KeyPair, u64)> =
            vec![(&keys[0], 100), (&keys[1], 100), (&keys[4], 100)];
        let lunatic = build_signed_tm_commit(
            chain_id,
            501,
            1_780_000_010,
            [0xEE; 32],
            [0xFF; 32],
            &lunatic_set,
            &[0, 1, 2],
        );
        // Normal light-client update MUST refuse adjacent lunatic header even though overlap is 50% > 1/3!
        assert!(verify_skipping_commit(&trusted, &lunatic, None, None, 1_780_001_000).is_err());
        let lun = verify_tendermint_misbehaviour(
            &trusted,
            &params,
            &TendermintMisbehaviour {
                header_1: lunatic,
                header_2: None,
            },
            1_780_001_000,
        )
        .expect("lunatic header detected");
        assert_eq!(lun.kind, TendermintMisbehaviourKind::LunaticHeader);
        assert_eq!(lun.culprits.len(), 2);
        assert_eq!(lun.culprit_trusted_power, 200);
    }

    #[test]
    fn a_skipping_commit_that_rebuilds_its_header_needs_no_app_hash_proof() {
        let chain_id = "noble-1";
        let keyring = keys(4);
        let trusted_vals: Vec<TendermintValidator> = keyring
            .iter()
            .map(|key| TendermintValidator {
                address: validator_address_of(&key.public_key_bytes()),
                public_key: key.public_key_bytes(),
                voting_power: 100,
            })
            .collect();
        let target_vals = trusted_vals.clone();
        let mut target = synthetic_commit(&[100, 100, 100, 100], 3);
        target.chain_id = chain_id.to_string();
        target.height = 101;
        target.validators_hash = validator_set_hash(&target_vals);
        target.next_validators_hash = validator_set_hash(&target_vals);
        target.validators = target_vals.clone();
        target.block_hash = target.header_hash();
        resign(&mut target, &keyring);

        let trusted = TrustedTendermintState {
            chain_id: chain_id.to_string(),
            height: 100,
            time_secs: 1_699_999_000,
            trusting_period_secs: 86_400,
            validators: trusted_vals,
            next_validators_hash: validator_set_hash(&target_vals),
        };
        let verified = verify_skipping_commit(&trusted, &target, None, None, 1_700_000_010)
            .expect("a header that rebuilds the signed block id proves its own app hash");
        assert_eq!(verified.app_hash, target.app_hash);

        let mut tampered = target.clone();
        tampered.app_hash = [0x5cu8; 32];
        assert!(matches!(
            verify_skipping_commit(&trusted, &tampered, None, None, 1_700_000_010),
            Err(AdapterError::ConsensusRule { .. })
        ));
    }

    #[test]
    fn the_pinned_era_bound_is_asymmetric_and_bounded() {
        const PIN: u64 = 200_000;
        assert!(height_within_pinned_era(PIN, PIN));
        assert!(height_within_pinned_era(PIN, PIN + MAX_HEIGHT_DRIFT));
        assert!(height_within_pinned_era(PIN, 5_000_000));
        assert!(height_within_pinned_era(PIN, PIN - MAX_HEIGHT_DRIFT));
        assert!(!height_within_pinned_era(PIN, PIN - MAX_HEIGHT_DRIFT - 1));
        assert!(!height_within_pinned_era(u64::MAX, 0));
    }

    #[test]
    fn the_attested_parent_is_the_signed_headers_last_block_id() {
        let commit = noble_commit();
        let golden = evidence_for(&adapter(), &commit);
        crate::cross_domain::external::spec::assert_parent_is_read_only_from_verified_evidence(
            &adapter(),
            &golden,
            commit.last_block_hash,
        );
    }

    /// The family's row of the shared adapter card.
    pub(crate) fn card() -> crate::tests::external_adapter_cards::Card {
        let commit = noble_commit();
        let golden = evidence_for(&adapter(), &commit);
        let policy = policy();
        crate::tests::external_adapter_cards::Card {
            spec: crate::cross_domain::external::intake::AdapterSpec::TendermintCommit {
                network: golden.network.clone(),
                chain_id: commit.chain_id.clone(),
                validator_set_hash: Some(validator_set_hash(&commit.validators)),
            },
            policy,
            golden,
        }
    }
}
