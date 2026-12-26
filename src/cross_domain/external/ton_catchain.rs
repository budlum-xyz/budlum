//! TON Masterchain key-block rotation, Catchain BFT supermajority, and dynamic
//! split/merge Workchain/Shardchain external finality adapter.
//!
//! Under Durov's Open Network consensus design (2018-2021), a single
//! `Masterchain` (`workchain_id = -1`, full shard prefix `0x8000_0000_0000_0000`)
//! finalizes blocks via bounded-session `Catchain` BFT commits signed by
//! strictly more than `2/3` of the active validator stake established by the
//! latest Masterchain key-block, and embeds a canonical `ShardHashes` Merkle
//! dictionary binding every dynamically split or merged `Workchain` shard.
//!
//! Verification enforces six invariants:
//!
//! 1. **Key-block validator rotation**: starts from the governance-pinned key
//!    block (`key_block_seqno`, `[utime_since, utime_until)`, bonded validator
//!    set) and optionally advances through a strictly ascending chain of up to
//!    `8` key-block handoffs, each signed by strictly more than `2/3` of its
//!    predecessor set's total stake over the successor validator-set digest.
//! 2. **Masterchain header & validity window**: `mc_seqno > active.key_seqno`,
//!    `gen_utime` lies inside `[active.utime_since, active.utime_until)`, and
//!    both `root_hash` and `file_hash` equal their self-derived hashes.
//! 3. **Catchain BFT commit**: distinct active validators with combined weight
//!    strictly exceeding `2/3 * total_weight` sign `(network, catchain_seqno,
//!    validator_list_hash, mc_seqno, root_hash, file_hash)`.
//! 4. **One pinned account**: the anchor names the workchain and the leading
//!    64 bits of the account the domain speaks for. The same account id exists
//!    in every workchain, and a block carries one state root per shard, so an
//!    evidence that chose its own shard could answer with the state of another
//!    contract, or fill the block's one slot with a shard nobody asked about.
//!    Only the shard that holds the pinned account is accepted, however the
//!    workchain has split or merged since the pin.
//! 5. **Shardchain inclusion**: a workchain's shards are the leaves of a binary
//!    tree whose path from the root spells the shard prefix. The `ShardDescr`
//!    carries a Merkle path into `mc.shard_hashes_root`, and the path's lowest
//!    turns must be the bits of its prefix. A shard registered anywhere else,
//!    an unsplit parent beside its own child for instance, has no such path.
//! 6. **Hybrid post-quantum non-downgrade**: any validator carrying an
//!    disabled signature profile public key MUST attach a valid disabled signature profile co-signature under
//!    [`crate::crypto::ctx::CROSS_DOMAIN_V1`].
//!
//! WIRING: implements `ExternalFinalityAdapter` for `ExternalDomainRegistry`
//! (pairing with `execution/tvm`); reached from `AdapterSpec::TonCatchainBft` through
//! `IntakeState::register_domain`, where an unpinned spec is refused with
//! `IntakeError::CommitteeNotPinned`.

use crate::crypto::facts::{CryptoObserver, ObservedScheme};
use crate::crypto::scheme::SchemeId;
use crate::domain::types::Hash32;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;

use super::selftest::{BytePatch, ExpectedRefusal, FaultProbe, RefusalKind};
use super::spec::{
    AdapterDescriptor, AdapterError, AdapterId, DomainKey, ExternalFinalityAdapter,
    FinalityAttestation, FinalityKind, RawConsensusEvidence, SecurityBacking, TimeUnit, TrustModel,
    VerificationPolicy,
};

const ADAPTER_NAME: &str = "ton-catchain-v1";
const ADAPTER_VERSION: u32 = 1;
const EVIDENCE_VERSION: u32 = 1;
const CATCHAIN_COMMIT_DEPTH: u64 = 1;

/// Maximum dynamic shard split depth in TON (`60` prefix bits; lowest tag bit `>= 1 << 3`).
const MAX_SHARD_SPLIT_DEPTH: u32 = 60;

const PAYLOAD_MAGIC: &[u8; 8] = b"BDLMTN01";
const MAX_TON_PAYLOAD_BYTES: usize = 512 * 1024;
const MAX_TON_VALIDATORS: usize = 256;
const MAX_KEY_BLOCK_ROTATIONS: usize = 8;
/// Prefix turns (at most `MAX_SHARD_SPLIT_DEPTH`) plus the levels above the
/// workchain's own tree.
const MAX_SHARD_MERKLE_DEPTH: usize = 63;
/// The workchain identifier of the Masterchain itself.
const MASTERCHAIN_WORKCHAIN_ID: i32 = -1;
/// The Masterchain is never split: its shard prefix is the bare tag bit.
const MASTERCHAIN_SHARD_PREFIX: u64 = 1u64 << 63;

/// One validator in a TON Masterchain `ValidatorSet` (`ConfigParam 34`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TonValidator {
    /// Classical Ed25519 verifying key (`SigPubKey`, 32 bytes).
    pub ed25519_pubkey: [u8; 32],
    /// Non-zero validator consensus weight.
    pub weight: u64,
    /// Optional disabled signature profile post-quantum public key enforced on every Catchain
    /// and key-block rotation vote.
    #[serde(default)]
    pub pq_pubkey: Vec<u8>,
}

/// Governance-pinned TON Masterchain key-block validator anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedTonMasterchainAnchor {
    /// Masterchain sequence number of the pinned key block.
    pub key_block_seqno: u64,
    /// Inclusive start timestamp (`utime_since`) of the validator cycle.
    pub utime_since: u64,
    /// Exclusive end timestamp (`utime_until`, must exceed `utime_since`).
    pub utime_until: u64,
    /// Workchain of the account this domain speaks for (`-1` for a Masterchain
    /// account, whose state is the Masterchain's own).
    pub workchain_id: i32,
    /// Leading 64 bits of that account's 256-bit id: they select its shard.
    pub account_prefix: u64,
    /// Active validators committed in this key block (`ConfigParam 34`).
    pub validators: Vec<TonValidator>,
}

impl PinnedTonMasterchainAnchor {
    /// Canonical length-prefixed SHA3-256 commitment over the pinned key-block
    /// sequence number, validator-cycle timestamps, the account the domain
    /// speaks for, and the `ConfigParam 34` set.
    ///
    /// WIRING: checked in constant time by `crate::cross_domain::economic_guard`
    /// on both backing refreshes and contradiction submissions.
    #[must_use]
    pub fn canonical_pin_digest(&self) -> Hash32 {
        let mut acc = crate::core::hash::hash_fields_bytes(&[
            b"BDLM_TON_PIN_V1",
            &self.key_block_seqno.to_le_bytes(),
            &self.utime_since.to_le_bytes(),
            &self.utime_until.to_le_bytes(),
            &self.workchain_id.to_le_bytes(),
            &self.account_prefix.to_le_bytes(),
            &(self.validators.len() as u64).to_le_bytes(),
        ]);
        for v in &self.validators {
            acc = crate::core::hash::hash_fields_bytes(&[
                b"BDLM_TON_PIN_V1",
                &[1u8],
                &acc,
                &v.ed25519_pubkey,
                &v.weight.to_le_bytes(),
                &v.pq_pubkey,
            ]);
        }
        acc
    }

    /// Return the consensus weight and whether an disabled signature profile co-signing key is
    /// registered for `pubkey`.
    ///
    /// WIRING: used by `crate::cross_domain::economic_guard` for incremental
    /// per-offender TON Catchain slashing accounting.
    #[must_use]
    pub fn validator_member_info(&self, pubkey: &[u8; 32]) -> Option<(u128, bool)> {
        self.validators
            .iter()
            .find(|v| bool::from(v.ed25519_pubkey.ct_eq(pubkey)))
            .map(|v| (u128::from(v.weight), !v.pq_pubkey.is_empty()))
    }
}

/// Detached hybrid signature on a TON Catchain commit, key-block rotation, or
/// equivocation proof.
///
/// WIRING: verified by [`TonCatchainAdapter`] and [`verify_ton_catchain_equivocation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchainSig {
    /// Validator Ed25519 `SigPubKey` (32 bytes).
    pub signer_pubkey: [u8; 32],
    /// Detached Ed25519 signature bytes.
    pub ed25519_sig: Vec<u8>,
    /// Mandatory disabled signature profile co-signature when `pq_pubkey` is configured.
    #[serde(default)]
    pub pq_sig: Vec<u8>,
}

/// Permissionless TON Masterchain Catchain equivocation proof demonstrating
/// that one or more pinned validators committed two distinct `(root_hash,
/// file_hash)` pairs at the same `(key_block_seqno, catchain_seqno, mc_seqno)`.
///
/// WIRING: verified in production by [`verify_ton_catchain_equivocation`] via
/// `crate::cross_domain::economic_guard::BridgeEconomicGuard::submit_contradiction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TonCatchainEquivocationProof {
    /// Key-block sequence number identifying the active validator cycle.
    pub key_block_seqno: u64,
    /// Catchain session number of both conflicting commits.
    pub catchain_seqno: u64,
    /// Masterchain block sequence number of both conflicting commits (`> 0`).
    pub mc_seqno: u64,
    /// First attested Masterchain `root_hash` (non-zero).
    pub root_hash_a: Hash32,
    /// First attested BOC `file_hash` (non-zero).
    pub file_hash_a: Hash32,
    /// Hybrid validator signatures on `(root_hash_a, file_hash_a)`.
    pub sigs_a: Vec<CatchainSig>,
    /// Second conflicting Masterchain `root_hash` (non-zero).
    pub root_hash_b: Hash32,
    /// Second conflicting BOC `file_hash` (non-zero).
    pub file_hash_b: Hash32,
    /// Hybrid validator signatures on `(root_hash_b, file_hash_b)`.
    pub sigs_b: Vec<CatchainSig>,
}

/// Verified outcome of [`verify_ton_catchain_equivocation`].
///
/// WIRING: consumed by `crate::cross_domain::economic_guard` when freezing a
/// faulted TON domain and accounting for slashed Catchain validator stake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTonCatchainSlash {
    /// Canonical order-independent digest of the proven Catchain equivocation.
    pub evidence_digest: Hash32,
    /// Masterchain sequence number of the equivocation.
    pub mc_seqno: u64,
    /// Catchain session sequence number of the equivocation.
    pub catchain_seqno: u64,
    /// Sorted unique Ed25519 keys of proven equivocating validators.
    pub offenders: Vec<[u8; 32]>,
    /// Aggregate validator weight attributable to `offenders`.
    pub slashed_weight: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct KeyBlockRotation {
    new_key_block_seqno: u64,
    utime_since: u64,
    utime_until: u64,
    next_validators: Vec<TonValidator>,
    next_validator_list_hash: Hash32,
    prev_committee_sigs: Vec<CatchainSig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TonShardProof {
    workchain_id: i32,
    shard_prefix: u64,
    shard_seqno: u64,
    state_root: Hash32,
    tx_root: Hash32,
    event_root: Hash32,
    file_hash: Hash32,
    leaf_index: u64,
    merkle_siblings: Vec<Hash32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TonMasterchainBlock {
    key_block_seqno: u64,
    catchain_seqno: u64,
    mc_seqno: u64,
    gen_utime: u64,
    prev_root_hash: Hash32,
    mc_state_root: Hash32,
    mc_tx_root: Hash32,
    mc_event_root: Hash32,
    shard_hashes_root: Hash32,
    root_hash: Hash32,
    file_hash: Hash32,
}

impl TonMasterchainBlock {
    #[must_use]
    fn compute_root_hash(&self, network: &str, validator_list_hash: &Hash32) -> Hash32 {
        crate::core::hash::hash_fields_bytes(&[
            b"BDLM_TON_MC_ROOT_V1",
            network.as_bytes(),
            &(-1i32).to_le_bytes(),
            &MASTERCHAIN_SHARD_PREFIX.to_le_bytes(),
            &self.key_block_seqno.to_le_bytes(),
            &self.catchain_seqno.to_le_bytes(),
            &self.mc_seqno.to_le_bytes(),
            &self.gen_utime.to_le_bytes(),
            validator_list_hash,
            &self.prev_root_hash,
            &self.mc_state_root,
            &self.mc_tx_root,
            &self.mc_event_root,
            &self.shard_hashes_root,
        ])
    }

    #[must_use]
    fn compute_file_hash(&self, root_hash: &Hash32) -> Hash32 {
        crate::core::hash::hash_fields_bytes(&[
            b"BDLM_TON_FILE_V1",
            root_hash,
            &self.mc_seqno.to_le_bytes(),
            &self.shard_hashes_root,
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TonCatchainEvidence {
    rotations: Vec<KeyBlockRotation>,
    masterchain: TonMasterchainBlock,
    catchain_sigs: Vec<CatchainSig>,
    /// The shard that holds the pinned account; absent when that account lives
    /// on the Masterchain.
    target_shard: Option<TonShardProof>,
}

/// The number of leading account bits a TON shard prefix fixes. The prefix ends
/// in a tag bit, which is the lowest one set.
fn shard_prefix_len(prefix: u64) -> Result<u32, AdapterError> {
    if prefix == 0 {
        return Err(AdapterError::ConsensusRule {
            rule: "TON shard_prefix cannot be zero (missing trailing tag bit)".into(),
        });
    }
    let prefix_len = 63u32.saturating_sub(prefix.trailing_zeros());
    if prefix_len > MAX_SHARD_SPLIT_DEPTH {
        return Err(AdapterError::ConsensusRule {
            rule: format!("TON shard split depth {prefix_len} exceeds {MAX_SHARD_SPLIT_DEPTH}"),
        });
    }
    Ok(prefix_len)
}

/// The leading `bits` of `value`, as a number. Zero bits are the number zero.
fn leading_bits(value: u64, bits: u32) -> u64 {
    value
        .checked_shr(64u32.saturating_sub(bits))
        .unwrap_or_default()
}

/// Compute the canonical validator-list commitment for a TON key-block cycle.
#[must_use]
pub(crate) fn compute_validator_list_hash(
    utime_since: u64,
    utime_until: u64,
    validators: &[TonValidator],
) -> Hash32 {
    let mut acc = crate::core::hash::hash_fields_bytes(&[
        b"BDLM_TON_VALSET_V1",
        &utime_since.to_le_bytes(),
        &utime_until.to_le_bytes(),
        &(validators.len() as u64).to_le_bytes(),
    ]);
    for v in validators {
        acc = crate::core::hash::hash_fields_bytes(&[
            b"BDLM_TON_VALSET_V1",
            &acc,
            &v.ed25519_pubkey,
            &v.weight.to_le_bytes(),
            &v.pq_pubkey,
        ]);
    }
    acc
}

#[must_use]
fn key_block_rotation_sign_bytes(
    network: &str,
    prev_key_seqno: u64,
    new_key_seqno: u64,
    utime_since: u64,
    utime_until: u64,
    next_validator_list_hash: &Hash32,
) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_TON_KEYBLOCK_V1",
        network.as_bytes(),
        &prev_key_seqno.to_le_bytes(),
        &new_key_seqno.to_le_bytes(),
        &utime_since.to_le_bytes(),
        &utime_until.to_le_bytes(),
        next_validator_list_hash,
    ])
}

/// Compute the canonical TON Masterchain Catchain commit signing digest.
#[must_use]
pub(crate) fn catchain_commit_sign_bytes(
    network: &str,
    catchain_seqno: u64,
    validator_list_hash: &Hash32,
    mc_seqno: u64,
    root_hash: &Hash32,
    file_hash: &Hash32,
) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_TON_CATCHAIN_V1",
        network.as_bytes(),
        &catchain_seqno.to_le_bytes(),
        validator_list_hash,
        &mc_seqno.to_le_bytes(),
        root_hash,
        file_hash,
    ])
}

#[must_use]
fn shard_descr_leaf(shard: &TonShardProof) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_TON_SHARD_LEAF_V1",
        &shard.workchain_id.to_le_bytes(),
        &shard.shard_prefix.to_le_bytes(),
        &shard.shard_seqno.to_le_bytes(),
        &shard.state_root,
        &shard.tx_root,
        &shard.event_root,
        &shard.file_hash,
    ])
}

#[must_use]
fn shard_merkle_node(left: &Hash32, right: &Hash32) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[b"BDLM_TON_SHARD_NODE_V1", left, right])
}

#[must_use]
const fn has_supermajority(signed: u128, total: u128) -> bool {
    crate::consensus::quorum_math::has_strict_two_thirds(signed, total)
}

#[must_use]
const fn min_supermajority_weight(total: u128) -> u128 {
    crate::consensus::quorum_math::strict_two_thirds_threshold(total)
}

type TonValidatorIndex<'a> = (BTreeMap<[u8; 32], &'a TonValidator>, u128, Hash32);

fn validate_validator_set(
    utime_since: u64,
    utime_until: u64,
    validators: &[TonValidator],
) -> Result<TonValidatorIndex<'_>, AdapterError> {
    if utime_until <= utime_since {
        return Err(AdapterError::ConsensusRule {
            rule: "TON validator cycle utime_until must exceed utime_since".into(),
        });
    }
    if validators.is_empty() || validators.len() > MAX_TON_VALIDATORS {
        return Err(AdapterError::ConsensusRule {
            rule: format!(
                "TON validator set size {} outside 1..={MAX_TON_VALIDATORS}",
                validators.len()
            ),
        });
    }
    let mut by_key = BTreeMap::new();
    let mut total = 0u128;
    for v in validators {
        if v.ed25519_pubkey == [0u8; 32] || v.weight == 0 {
            return Err(AdapterError::ConsensusRule {
                rule: "TON validator must have non-zero pubkey and positive weight".into(),
            });
        }
        if !v.pq_pubkey.is_empty() {
            return Err(AdapterError::ConsensusRule {
                rule: "TON validator names the retired post-quantum signature profile".into(),
            });
        }
        if by_key.insert(v.ed25519_pubkey, v).is_some() {
            return Err(AdapterError::ConsensusRule {
                rule: "duplicate Ed25519 public key in TON validator set".into(),
            });
        }
        total =
            total
                .checked_add(u128::from(v.weight))
                .ok_or_else(|| AdapterError::ConsensusRule {
                    rule: "TON validator set total weight overflow".into(),
                })?;
    }
    let vhash = compute_validator_list_hash(utime_since, utime_until, validators);
    Ok((by_key, total, vhash))
}

fn verify_catchain_quorum(
    committee: &BTreeMap<[u8; 32], &TonValidator>,
    total_weight: u128,
    sigs: &[CatchainSig],
    msg: &Hash32,
    what: &str,
) -> Result<(u128, bool), AdapterError> {
    if sigs.is_empty() || sigs.len() > committee.len() {
        return Err(AdapterError::ConsensusRule {
            rule: format!("invalid {what} signature count {}", sigs.len()),
        });
    }
    let mut seen = BTreeSet::new();
    let mut signed = 0u128;
    let mut all_pq = true;
    for sig in sigs {
        if !seen.insert(sig.signer_pubkey) {
            return Err(AdapterError::ConsensusRule {
                rule: format!("duplicate validator signature in {what}"),
            });
        }
        let Some(v) = committee.get(&sig.signer_pubkey) else {
            return Err(AdapterError::ConsensusRule {
                rule: format!("signer not in active TON validator set for {what}"),
            });
        };
        crate::crypto::primitives::verify_signature(msg, &sig.ed25519_sig, &v.ed25519_pubkey)
            .map_err(|_| AdapterError::Crypto {
                what: format!("invalid Ed25519 signature in {what}"),
            })?;
        // The post-quantum co-signature profile is retired: a co-signature
        // riding along with a valid Ed25519 signature is refused, not ignored,
        // so one vote has exactly one accepted encoding.
        if !v.pq_pubkey.is_empty() || !sig.pq_sig.is_empty() {
            return Err(AdapterError::Crypto {
                what: format!("{what} carries a co-signature in the retired post-quantum profile"),
            });
        }
        all_pq = false;
        signed = signed.checked_add(u128::from(v.weight)).ok_or_else(|| {
            AdapterError::ConsensusRule {
                rule: format!("{what} signed weight overflow"),
            }
        })?;
    }
    if !has_supermajority(signed, total_weight) {
        return Err(AdapterError::ConsensusRule {
            rule: format!("{what} signed weight {signed} does not exceed 2/3 of {total_weight}"),
        });
    }
    Ok((signed, all_pq))
}

fn verify_shard_proof(
    pinned: &PinnedTonMasterchainAnchor,
    shard: &TonShardProof,
    mc_shard_root: &Hash32,
) -> Result<(), AdapterError> {
    if shard.workchain_id == MASTERCHAIN_WORKCHAIN_ID {
        return Err(AdapterError::ConsensusRule {
            rule: "ShardHashes entry cannot claim Masterchain workchain_id -1".into(),
        });
    }
    if shard.shard_seqno == 0
        || shard.state_root == [0u8; 32]
        || shard.file_hash == [0u8; 32]
        || shard.merkle_siblings.len() > MAX_SHARD_MERKLE_DEPTH
    {
        return Err(AdapterError::ConsensusRule {
            rule: "malformed TON ShardDescr metadata or bounds".into(),
        });
    }
    let prefix_len = shard_prefix_len(shard.shard_prefix)?;
    if shard.workchain_id != pinned.workchain_id
        || leading_bits(shard.shard_prefix, prefix_len)
            != leading_bits(pinned.account_prefix, prefix_len)
    {
        return Err(AdapterError::ConsensusRule {
            rule: "TON shard does not hold the account the domain is pinned to".into(),
        });
    }

    // The turns nearest the leaf are the bits of the prefix; what lies above
    // them places the workchain. A path too short to spell the prefix has no
    // room for it.
    let turns = shard.leaf_index & ((1u64 << prefix_len) - 1);
    if shard.merkle_siblings.len() < prefix_len as usize
        || turns != leading_bits(shard.shard_prefix, prefix_len)
    {
        return Err(AdapterError::ConsensusRule {
            rule: "TON ShardHashes path does not spell the shard prefix".into(),
        });
    }
    if shard.merkle_siblings.len() < 64 && (shard.leaf_index >> shard.merkle_siblings.len()) != 0 {
        return Err(AdapterError::ConsensusRule {
            rule: "TON ShardHashes leaf_index out of bounds for proof depth".into(),
        });
    }
    let mut acc = shard_descr_leaf(shard);
    let mut idx = shard.leaf_index;
    for sib in &shard.merkle_siblings {
        acc = if idx & 1 == 0 {
            shard_merkle_node(&acc, sib)
        } else {
            shard_merkle_node(sib, &acc)
        };
        idx >>= 1;
    }
    if !bool::from(acc.ct_eq(mc_shard_root)) {
        return Err(AdapterError::ConsensusRule {
            rule: "TON ShardDescr Merkle proof does not resolve to Masterchain shard_hashes_root"
                .into(),
        });
    }
    Ok(())
}

#[cfg(test)]
fn encode_ton_evidence(bundle: &TonCatchainEvidence) -> Result<Vec<u8>, String> {
    let body =
        bincode::serialize(bundle).map_err(|e| format!("ton-catchain encode failed: {e}"))?;
    let total = PAYLOAD_MAGIC.len().saturating_add(body.len());
    if total > MAX_TON_PAYLOAD_BYTES {
        return Err(format!(
            "ton-catchain payload {total} exceeds ceiling {MAX_TON_PAYLOAD_BYTES}"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_ton_evidence(payload: &[u8]) -> Result<TonCatchainEvidence, AdapterError> {
    if payload.len() < PAYLOAD_MAGIC.len() {
        return Err(AdapterError::Malformed {
            offset: 0,
            reason: "TON Catchain payload shorter than 8-byte magic prefix".into(),
        });
    }
    if payload.len() > MAX_TON_PAYLOAD_BYTES {
        return Err(AdapterError::Malformed {
            offset: MAX_TON_PAYLOAD_BYTES,
            reason: format!("TON Catchain payload exceeds {MAX_TON_PAYLOAD_BYTES} bytes"),
        });
    }
    if payload.get(0..8) != Some(PAYLOAD_MAGIC.as_slice()) {
        return Err(AdapterError::Malformed {
            offset: 0,
            reason: "TON Catchain payload magic mismatch".into(),
        });
    }
    let body = payload.get(8..).ok_or_else(|| AdapterError::Malformed {
        offset: 8,
        reason: "missing TON Catchain payload body".into(),
    })?;
    let decoded =
        crate::network::bounded_bincode::decode_bounded_bincode(body, MAX_TON_PAYLOAD_BYTES)
            .map_err(|e| AdapterError::Malformed {
                offset: 8,
                reason: format!("invalid TON Catchain evidence: {e}"),
            })?;
    if bincode::serialized_size(&decoded).ok() != u64::try_from(body.len()).ok() {
        return Err(AdapterError::Malformed {
            offset: 8,
            reason: "trailing bytes after canonical TON Catchain evidence".into(),
        });
    }
    Ok(decoded)
}

fn verify_ton_slash_side(
    committee: &BTreeMap<[u8; 32], &TonValidator>,
    sigs: &[CatchainSig],
    msg: &Hash32,
    what: &str,
) -> Result<BTreeSet<[u8; 32]>, AdapterError> {
    if sigs.is_empty() || sigs.len() > committee.len() {
        return Err(AdapterError::ConsensusRule {
            rule: format!("invalid {what} signature count {}", sigs.len()),
        });
    }
    let mut seen = BTreeSet::new();
    for sig in sigs {
        if !seen.insert(sig.signer_pubkey) {
            return Err(AdapterError::ConsensusRule {
                rule: format!("duplicate validator signature in {what}"),
            });
        }
        let Some(val) = committee.get(&sig.signer_pubkey) else {
            return Err(AdapterError::ConsensusRule {
                rule: format!("unknown validator signature in {what}"),
            });
        };
        crate::crypto::primitives::verify_signature(msg, &sig.ed25519_sig, &val.ed25519_pubkey)
            .map_err(|_| AdapterError::Crypto {
                what: format!("invalid Ed25519 signature in {what}"),
            })?;
        if !val.pq_pubkey.is_empty() || !sig.pq_sig.is_empty() {
            return Err(AdapterError::Crypto {
                what: format!("{what} carries a co-signature in the retired post-quantum profile"),
            });
        }
    }
    Ok(seen)
}

/// Verify permissionless TON Masterchain Catchain equivocation evidence against
/// a governance-pinned [`PinnedTonMasterchainAnchor`].
///
/// WIRING: invoked in production by
/// `crate::cross_domain::economic_guard::BridgeEconomicGuard::submit_contradiction`.
///
/// # Errors
///
/// Returns [`AdapterError`] when the pinned validator set is malformed, the
/// key-block sequence mismatches or `mc_seqno <= key_block_seqno`, the committed
/// `(root_hash, file_hash)` pairs are zero or identical, any signature fails
/// Ed25519 or mandatory disabled signature profile verification, or no validator signed both sides.
pub fn verify_ton_catchain_equivocation(
    network: &str,
    pinned: &PinnedTonMasterchainAnchor,
    proof: &TonCatchainEquivocationProof,
) -> Result<VerifiedTonCatchainSlash, AdapterError> {
    if network.trim().is_empty() {
        return Err(AdapterError::ConsensusRule {
            rule: "TON Catchain equivocation network cannot be empty".into(),
        });
    }
    let (committee, _total, vhash) =
        validate_validator_set(pinned.utime_since, pinned.utime_until, &pinned.validators)?;
    if proof.key_block_seqno != pinned.key_block_seqno || proof.mc_seqno <= pinned.key_block_seqno {
        return Err(AdapterError::ConsensusRule {
            rule: "TON Catchain equivocation key_block_seqno mismatch or non-advancing mc_seqno"
                .into(),
        });
    }
    if bool::from(proof.root_hash_a.ct_eq(&[0u8; 32]))
        || bool::from(proof.file_hash_a.ct_eq(&[0u8; 32]))
        || bool::from(proof.root_hash_b.ct_eq(&[0u8; 32]))
        || bool::from(proof.file_hash_b.ct_eq(&[0u8; 32]))
    {
        return Err(AdapterError::ConsensusRule {
            rule: "TON Catchain equivocation requires non-zero root_hash and file_hash".into(),
        });
    }
    let same_root = bool::from(proof.root_hash_a.ct_eq(&proof.root_hash_b));
    let same_file = bool::from(proof.file_hash_a.ct_eq(&proof.file_hash_b));
    if same_root && same_file {
        return Err(AdapterError::ConsensusRule {
            rule: "TON Catchain equivocation submits identical Masterchain commits".into(),
        });
    }
    let msg_a = catchain_commit_sign_bytes(
        network,
        proof.catchain_seqno,
        &vhash,
        proof.mc_seqno,
        &proof.root_hash_a,
        &proof.file_hash_a,
    );
    let msg_b = catchain_commit_sign_bytes(
        network,
        proof.catchain_seqno,
        &vhash,
        proof.mc_seqno,
        &proof.root_hash_b,
        &proof.file_hash_b,
    );
    let set_a = verify_ton_slash_side(&committee, &proof.sigs_a, &msg_a, "ton-slash-a")?;
    let set_b = verify_ton_slash_side(&committee, &proof.sigs_b, &msg_b, "ton-slash-b")?;
    let offenders: Vec<[u8; 32]> = set_a.intersection(&set_b).copied().collect();
    if offenders.is_empty() {
        return Err(AdapterError::ConsensusRule {
            rule: "TON Catchain equivocation has no overlapping offending validator".into(),
        });
    }
    let mut slashed = 0u128;
    for pk in &offenders {
        if let Some(v) = committee.get(pk) {
            slashed = slashed.saturating_add(u128::from(v.weight));
        }
    }
    let ((lo_root, lo_file), (hi_root, hi_file)) =
        if (proof.root_hash_a.as_slice(), proof.file_hash_a.as_slice())
            <= (proof.root_hash_b.as_slice(), proof.file_hash_b.as_slice())
        {
            (
                (&proof.root_hash_a, &proof.file_hash_a),
                (&proof.root_hash_b, &proof.file_hash_b),
            )
        } else {
            (
                (&proof.root_hash_b, &proof.file_hash_b),
                (&proof.root_hash_a, &proof.file_hash_a),
            )
        };
    let kb_le = proof.key_block_seqno.to_le_bytes();
    let cc_le = proof.catchain_seqno.to_le_bytes();
    let mc_le = proof.mc_seqno.to_le_bytes();
    let count_le = (offenders.len() as u64).to_le_bytes();
    let mut fields: Vec<&[u8]> = Vec::with_capacity(offenders.len().saturating_add(11));
    fields.push(b"BDLM_TON_SLASH_V1");
    fields.push(network.as_bytes());
    fields.push(&vhash);
    fields.push(&kb_le);
    fields.push(&cc_le);
    fields.push(&mc_le);
    fields.push(lo_root);
    fields.push(lo_file);
    fields.push(hi_root);
    fields.push(hi_file);
    fields.push(&count_le);
    for pk in &offenders {
        fields.push(pk);
    }
    Ok(VerifiedTonCatchainSlash {
        evidence_digest: crate::core::hash::hash_fields_bytes(&fields),
        mc_seqno: proof.mc_seqno,
        catchain_seqno: proof.catchain_seqno,
        offenders,
        slashed_weight: slashed,
    })
}

/// External finality adapter for TON Masterchain Catchain BFT and dynamically
/// split/merged Workchain Shardchains.
pub struct TonCatchainAdapter {
    network: String,
    pinned: Option<PinnedTonMasterchainAnchor>,
    golden: Option<RawConsensusEvidence>,
    descriptor: AdapterDescriptor,
}

impl TonCatchainAdapter {
    /// Construct a `TonCatchainAdapter` bound to `network` and its pinned
    /// Masterchain key-block validator set.
    #[must_use]
    pub fn new(network: impl Into<String>, pinned: Option<PinnedTonMasterchainAnchor>) -> Self {
        let network = network.into();
        let id = AdapterId::from_name(ADAPTER_NAME);
        let set_size = pinned.as_ref().map_or(0, |p| p.validators.len() as u64);
        let descriptor = AdapterDescriptor {
            id,
            name: ADAPTER_NAME.into(),
            adapter_version: ADAPTER_VERSION,
            accepted_evidence_versions: vec![EVIDENCE_VERSION],
            consensus_kind: "ton-masterchain-catchain-bft".into(),
            finality_kind: FinalityKind::ProtocolFinality,
            required_depth: CATCHAIN_COMMIT_DEPTH,
            time_unit: TimeUnit::Height,
            trust_model: TrustModel::HonestMajority { set_size },
        };
        Self {
            network,
            pinned,
            golden: None,
            descriptor,
        }
    }

    /// Attach a canonical golden sample for [`super::selftest::admit`].
    #[must_use]
    pub fn with_golden(mut self, golden: RawConsensusEvidence) -> Self {
        self.golden = Some(golden);
        self
    }

    fn verify_inner(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<(FinalityAttestation, bool), AdapterError> {
        if evidence.adapter != self.descriptor.id {
            return Err(AdapterError::WrongAdapter {
                expected: self.descriptor.name.clone(),
                found: hex::encode(evidence.adapter.as_bytes()),
            });
        }
        if evidence.evidence_version != EVIDENCE_VERSION {
            return Err(AdapterError::UnsupportedEvidenceVersion {
                version: evidence.evidence_version,
                accepted: EVIDENCE_VERSION.to_string(),
            });
        }
        if evidence.network != self.network {
            return Err(AdapterError::ConsensusRule {
                rule: format!(
                    "TON network mismatch: expected {}, got {}",
                    self.network, evidence.network
                ),
            });
        }
        let Some(pinned) = &self.pinned else {
            return Err(AdapterError::ConsensusRule {
                rule: "no governance-pinned TON Masterchain key-block configured".into(),
            });
        };

        let decoded = decode_ton_evidence(&evidence.payload)?;
        if decoded.rotations.len() > MAX_KEY_BLOCK_ROTATIONS {
            return Err(AdapterError::ConsensusRule {
                rule: format!(
                    "TON key-block rotation chain length {} exceeds {MAX_KEY_BLOCK_ROTATIONS}",
                    decoded.rotations.len()
                ),
            });
        }

        // 1. Walk authenticated key-block validator rotations from pinned anchor.
        let mut cur_key_seqno = pinned.key_block_seqno;
        let mut cur_since = pinned.utime_since;
        let mut cur_until = pinned.utime_until;
        let mut cur_validators: &[TonValidator] = &pinned.validators;
        let mut all_pq = true;

        for rot in &decoded.rotations {
            if rot.new_key_block_seqno <= cur_key_seqno {
                return Err(AdapterError::ConsensusRule {
                    rule: "TON key-block rotation seqno must strictly increase".into(),
                });
            }
            if rot.utime_since < cur_since || rot.utime_since > cur_until {
                return Err(AdapterError::ConsensusRule {
                    rule: "TON key-block rotation window has an unauthenticated gap".into(),
                });
            }
            // A rotation that ends its window no later than the current one
            // would let an outgoing set re-sign itself a shorter window and
            // never hand over.
            if rot.utime_until <= cur_until {
                return Err(AdapterError::ConsensusRule {
                    rule: "TON key-block rotation utime_until must strictly advance".into(),
                });
            }
            let (prev_map, prev_total, _) =
                validate_validator_set(cur_since, cur_until, cur_validators)?;
            let (_, _, expected_next_hash) =
                validate_validator_set(rot.utime_since, rot.utime_until, &rot.next_validators)?;
            if !bool::from(rot.next_validator_list_hash.ct_eq(&expected_next_hash)) {
                return Err(AdapterError::ConsensusRule {
                    rule: "TON key-block next_validator_list_hash mismatch".into(),
                });
            }
            let rot_msg = key_block_rotation_sign_bytes(
                &self.network,
                cur_key_seqno,
                rot.new_key_block_seqno,
                rot.utime_since,
                rot.utime_until,
                &rot.next_validator_list_hash,
            );
            let (_, rot_pq) = verify_catchain_quorum(
                &prev_map,
                prev_total,
                &rot.prev_committee_sigs,
                &rot_msg,
                "TON key-block rotation",
            )?;
            all_pq &= rot_pq;
            cur_key_seqno = rot.new_key_block_seqno;
            cur_since = rot.utime_since;
            cur_until = rot.utime_until;
            cur_validators = &rot.next_validators;
        }

        let (active_map, active_total, active_vhash) =
            validate_validator_set(cur_since, cur_until, cur_validators)?;

        // 2. Validate Masterchain header against active key block.
        let mc = &decoded.masterchain;
        if mc.key_block_seqno != cur_key_seqno {
            return Err(AdapterError::ConsensusRule {
                rule: format!(
                    "TON Masterchain block references key_block_seqno {}, active is {cur_key_seqno}",
                    mc.key_block_seqno
                ),
            });
        }
        if mc.mc_seqno <= cur_key_seqno {
            return Err(AdapterError::ConsensusRule {
                rule: "TON Masterchain mc_seqno must exceed active key_block_seqno".into(),
            });
        }
        if mc.gen_utime < cur_since || mc.gen_utime >= cur_until {
            return Err(AdapterError::ConsensusRule {
                rule: "TON Masterchain gen_utime falls outside active key-block cycle".into(),
            });
        }
        if mc.mc_state_root == [0u8; 32] || mc.shard_hashes_root == [0u8; 32] {
            return Err(AdapterError::ConsensusRule {
                rule: "TON Masterchain state_root and shard_hashes_root must be non-zero".into(),
            });
        }
        let expected_root = mc.compute_root_hash(&self.network, &active_vhash);
        if !bool::from(mc.root_hash.ct_eq(&expected_root)) {
            return Err(AdapterError::ConsensusRule {
                rule: "TON Masterchain root_hash mismatch".into(),
            });
        }
        let expected_file = mc.compute_file_hash(&mc.root_hash);
        if !bool::from(mc.file_hash.ct_eq(&expected_file)) {
            return Err(AdapterError::ConsensusRule {
                rule: "TON Masterchain file_hash mismatch".into(),
            });
        }

        // 3. Determine attested root (Masterchain or verified dynamic Shardchain).
        // The block is the Masterchain block either way: it is what the
        // validators signed, and what tells two shards of one block from two
        // blocks at one seqno.
        let (state_root, tx_root, event_root) = match &decoded.target_shard {
            Some(shard) => {
                verify_shard_proof(pinned, shard, &mc.shard_hashes_root)?;
                (shard.state_root, shard.tx_root, shard.event_root)
            }
            None if pinned.workchain_id == MASTERCHAIN_WORKCHAIN_ID => {
                (mc.mc_state_root, mc.mc_tx_root, mc.mc_event_root)
            }
            None => {
                return Err(AdapterError::ConsensusRule {
                    rule: "TON evidence shows no shard for a domain pinned to a workchain account"
                        .into(),
                });
            }
        };

        if policy.require_declared_match {
            if evidence.declared_height != mc.mc_seqno {
                return Err(AdapterError::DeclarationMismatch { field: "height" });
            }
            if !bool::from(evidence.declared_root.ct_eq(&state_root)) {
                return Err(AdapterError::DeclarationMismatch {
                    field: "state_root",
                });
            }
        }
        let need_depth = policy.min_depth.max(self.descriptor.required_depth);
        if CATCHAIN_COMMIT_DEPTH < need_depth {
            return Err(AdapterError::InsufficientDepth {
                observed: CATCHAIN_COMMIT_DEPTH,
                required: need_depth,
            });
        }
        if policy.max_age > 0 {
            if mc.mc_seqno > policy.now {
                return Err(AdapterError::Stale {
                    age: mc.mc_seqno - policy.now,
                    max_age: policy.max_age,
                });
            }
            let age = policy.now - mc.mc_seqno;
            if age > policy.max_age {
                return Err(AdapterError::Stale {
                    age,
                    max_age: policy.max_age,
                });
            }
        }

        // 4. Verify Catchain BFT session >2/3 stake commit signatures.
        let cc_msg = catchain_commit_sign_bytes(
            &self.network,
            mc.catchain_seqno,
            &active_vhash,
            mc.mc_seqno,
            &mc.root_hash,
            &mc.file_hash,
        );
        let (cc_signed, cc_pq) = verify_catchain_quorum(
            &active_map,
            active_total,
            &decoded.catchain_sigs,
            &cc_msg,
            "TON Catchain commit",
        )?;
        all_pq &= cc_pq;
        let required_weight = min_supermajority_weight(active_total);
        let shift = 128u32
            .saturating_sub(active_total.leading_zeros())
            .saturating_sub(64);
        let signers = u64::try_from(cc_signed >> shift).unwrap_or(u64::MAX);
        let required = u64::try_from(required_weight >> shift)
            .unwrap_or(u64::MAX)
            .max(1);

        let scheme = if all_pq {
            ObservedScheme::Scheme(SchemeId::BURNED_0102)
        } else {
            ObservedScheme::Scheme(SchemeId::ED25519)
        };
        let attestation = FinalityAttestation {
            adapter: self.descriptor.id,
            domain: DomainKey::from_parts(&self.descriptor.id, &evidence.network),
            height: mc.mc_seqno,
            state_root,
            attested_block_hash: Some(mc.root_hash),
            attested_event_root: (event_root != [0u8; 32]).then_some(event_root),
            attested_tx_root: (tx_root != [0u8; 32]).then_some(tx_root),
            finalized_at: mc.mc_seqno,
            time_unit: TimeUnit::Height,
            security: SecurityBacking::SignatureSet {
                scheme,
                signers,
                required,
                total_weight: active_total,
                slashable: true,
            },
            evidence_digest: evidence.digest(),
            adapter_version: self.descriptor.adapter_version,
            evidence_version: evidence.evidence_version,
        };
        Ok((attestation, all_pq))
    }
}

impl ExternalFinalityAdapter for TonCatchainAdapter {
    fn descriptor(&self) -> AdapterDescriptor {
        self.descriptor.clone()
    }

    /// A seqno holds the Masterchain's own roots and one set per shard, and
    /// the submitter picks which to carry. Only another block contradicts.
    fn has_pinned_trust_anchor(&self) -> bool {
        self.pinned
            .as_ref()
            .is_some_and(|p| p.utime_until > p.utime_since && !p.validators.is_empty())
    }

    fn verify(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, AdapterError> {
        self.verify_inner(evidence, policy).map(|(att, _)| att)
    }

    fn verify_observed(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
        observer: &mut dyn CryptoObserver,
    ) -> Result<FinalityAttestation, AdapterError> {
        let (att, all_pq) = self.verify_inner(evidence, policy)?;
        observer.observe(ObservedScheme::Scheme(SchemeId::ED25519));
        if all_pq {
            observer.observe(ObservedScheme::Scheme(SchemeId::BURNED_0102));
        }
        Ok(att)
    }

    fn fault_probes(&self) -> Vec<FaultProbe> {
        vec![
            FaultProbe {
                name: "refuses unsupported TON Catchain evidence version".into(),
                patch: BytePatch::EvidenceVersion { value: 4 },
                expect: ExpectedRefusal::Kind(RefusalKind::UnsupportedEvidenceVersion),
            },
            FaultProbe {
                name: "refuses foreign TON network".into(),
                patch: BytePatch::Network {
                    value: format!("{}-other", self.network),
                },
                expect: ExpectedRefusal::Kind(RefusalKind::ConsensusRule),
            },
            FaultProbe {
                name: "refuses mismatched declared Masterchain seqno".into(),
                patch: BytePatch::DeclaredHeight { value: u64::MAX },
                expect: ExpectedRefusal::Kind(RefusalKind::DeclarationMismatch),
            },
            FaultProbe {
                name: "refuses mismatched declared shard state root".into(),
                patch: BytePatch::DeclaredRoot { value: [0xEE; 32] },
                expect: ExpectedRefusal::Kind(RefusalKind::DeclarationMismatch),
            },
            FaultProbe {
                name: "refuses corrupted TON payload magic".into(),
                patch: BytePatch::InPayload {
                    offset: 0,
                    bytes: vec![0xAA, 0x55],
                },
                expect: ExpectedRefusal::Kind(RefusalKind::Malformed),
            },
            FaultProbe {
                name: "refuses excessive TON rotation count length prefix".into(),
                patch: BytePatch::InPayload {
                    offset: 8,
                    bytes: vec![0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                expect: ExpectedRefusal::Kind(RefusalKind::Malformed),
            },
            FaultProbe {
                name: "refuses truncated TON Catchain payload".into(),
                patch: BytePatch::TruncatePayload { keep: 5 },
                expect: ExpectedRefusal::Kind(RefusalKind::Malformed),
            },
        ]
    }

    fn golden_evidence(&self) -> Option<RawConsensusEvidence> {
        self.golden.clone()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::core::address::Address;
    use crate::cross_domain::external::selftest::admit;
    use crate::crypto::facts::CryptoFacts;
    use crate::crypto::primitives::KeyPair;

    /// An account in the left half of its workchain.
    const ACCOUNT_PREFIX: u64 = 0x1234_5678_9ABC_DEF0;
    /// The two halves of a workchain that split once.
    const LEFT_HALF: u64 = 1 << 62;
    const RIGHT_HALF: u64 = 3 << 62;

    struct TonTestKey {
        ed: KeyPair,
        weight: u64,
    }

    impl TonTestKey {
        fn new(seed: u8, weight: u64) -> Self {
            Self {
                ed: KeyPair::from_seed(&[seed; 32]).unwrap(),
                weight,
            }
        }

        fn validator(&self) -> TonValidator {
            TonValidator {
                ed25519_pubkey: self.ed.public_key_bytes(),
                weight: self.weight,
                pq_pubkey: Vec::new(),
            }
        }

        fn sign(&self, msg: &Hash32) -> CatchainSig {
            CatchainSig {
                signer_pubkey: self.ed.public_key_bytes(),
                ed25519_sig: self.ed.sign(msg).to_vec(),
                pq_sig: Vec::new(),
            }
        }
    }

    fn build_rotated_shard_fixture() -> (
        PinnedTonMasterchainAnchor,
        Vec<TonTestKey>,
        TonCatchainEvidence,
        RawConsensusEvidence,
    ) {
        let net = "ton-mainnet";
        let gen0 = [
            TonTestKey::new(11, 40),
            TonTestKey::new(12, 35),
            TonTestKey::new(13, 25),
        ];
        let gen1 = vec![
            TonTestKey::new(21, 30),
            TonTestKey::new(22, 30),
            TonTestKey::new(23, 25),
            TonTestKey::new(24, 15),
        ];
        let pinned = PinnedTonMasterchainAnchor {
            key_block_seqno: 1_000,
            utime_since: 10_000,
            utime_until: 20_000,
            workchain_id: 0,
            account_prefix: ACCOUNT_PREFIX,
            validators: gen0.iter().map(TonTestKey::validator).collect(),
        };
        let next_vals: Vec<TonValidator> = gen1.iter().map(TonTestKey::validator).collect();
        let next_vhash = compute_validator_list_hash(19_500, 30_000, &next_vals);
        let rot_msg = key_block_rotation_sign_bytes(net, 1_000, 2_000, 19_500, 30_000, &next_vhash);
        // gen0[0] + gen0[1] = 75/100 > 2/3.
        let rotation = KeyBlockRotation {
            new_key_block_seqno: 2_000,
            utime_since: 19_500,
            utime_until: 30_000,
            next_validators: next_vals,
            next_validator_list_hash: next_vhash,
            prev_committee_sigs: vec![gen0[0].sign(&rot_msg), gen0[1].sign(&rot_msg)],
        };

        // The basechain (workchain 0) has split once; the account is on the left.
        let mut left_shard = TonShardProof {
            workchain_id: 0,
            shard_prefix: LEFT_HALF,
            shard_seqno: 88_001,
            state_root: [0x51; 32],
            tx_root: [0x52; 32],
            event_root: [0x53; 32],
            file_hash: [0x54; 32],
            leaf_index: 0,
            merkle_siblings: Vec::new(),
        };
        let right_leaf = [0x9A; 32];
        left_shard.merkle_siblings = vec![right_leaf];
        let shard_hashes_root = shard_merkle_node(&shard_descr_leaf(&left_shard), &right_leaf);

        let mut mc = TonMasterchainBlock {
            key_block_seqno: 2_000,
            catchain_seqno: 77,
            mc_seqno: 2_050,
            gen_utime: 22_000,
            prev_root_hash: [0x11; 32],
            mc_state_root: [0x22; 32],
            mc_tx_root: [0x33; 32],
            mc_event_root: [0x44; 32],
            shard_hashes_root,
            root_hash: [0; 32],
            file_hash: [0; 32],
        };
        mc.root_hash = mc.compute_root_hash(net, &next_vhash);
        mc.file_hash = mc.compute_file_hash(&mc.root_hash);

        let cc_msg =
            catchain_commit_sign_bytes(net, 77, &next_vhash, 2_050, &mc.root_hash, &mc.file_hash);
        let catchain_sigs = vec![
            gen1[0].sign(&cc_msg),
            gen1[1].sign(&cc_msg),
            gen1[2].sign(&cc_msg),
        ];

        let bundle = TonCatchainEvidence {
            rotations: vec![rotation],
            masterchain: mc,
            catchain_sigs,
            target_shard: Some(left_shard),
        };
        let payload = encode_ton_evidence(&bundle).unwrap();
        let ev = RawConsensusEvidence {
            adapter: AdapterId::from_name(ADAPTER_NAME),
            evidence_version: EVIDENCE_VERSION,
            network: net.into(),
            payload,
            declared_height: 2_050,
            declared_root: [0x51; 32],
            submitter: Address::from([0x07; 32]),
        };
        (pinned, gen1, bundle, ev)
    }

    #[test]
    fn ton_keyblock_rotation_and_split_shard_passes_selftest_under_ed25519() {
        let (pinned, _, _, golden) = build_rotated_shard_fixture();
        let adapter =
            TonCatchainAdapter::new("ton-mainnet", Some(pinned)).with_golden(golden.clone());
        let policy = VerificationPolicy {
            min_depth: 1,
            require_declared_match: true,
            max_age: 100,
            now: 2_060,
            require_slashable: true,
        };

        let mut facts = CryptoFacts::default();
        let att = adapter
            .verify_observed(&golden, &policy, &mut facts)
            .unwrap();
        assert_eq!(att.height, 2_050);
        assert_eq!(att.state_root, [0x51; 32]);
        assert_eq!(att.attested_tx_root, Some([0x52; 32]));
        assert_eq!(att.attested_event_root, Some([0x53; 32]));
        assert_eq!(facts.count(ObservedScheme::Scheme(SchemeId::ED25519)), 1);
        assert_eq!(
            facts.count(ObservedScheme::Scheme(SchemeId::BURNED_0102)),
            0
        );

        let report = admit(&adapter, &policy);
        assert!(
            report.admitted,
            "TON Catchain selftest failed: {:?}",
            report.probes
        );
    }

    #[test]
    fn a_retired_cosignature_and_a_rotation_without_two_thirds_fail_closed() {
        let (pinned, _, mut bundle, mut ev) = build_rotated_shard_fixture();
        let adapter = TonCatchainAdapter::new("ton-mainnet", Some(pinned));
        let policy = VerificationPolicy {
            min_depth: 1,
            require_declared_match: true,
            max_age: 100,
            now: 2_060,
            require_slashable: true,
        };

        // 1. A stray co-signature in the retired post-quantum profile on a
        //    key-block rotation vote is a second encoding of that vote: refused.
        bundle.rotations[0].prev_committee_sigs[0].pq_sig = vec![0x24; 4_627];
        ev.payload = encode_ton_evidence(&bundle).unwrap();
        assert!(matches!(
            adapter.verify(&ev, &policy),
            Err(AdapterError::Crypto { ref what }) if what.contains("retired")
        ));
        bundle.rotations[0].prev_committee_sigs[0].pq_sig.clear();

        // 2. Key-block rotation with <= 2/3 stake (only 40/100) fails closed.
        bundle.rotations[0].prev_committee_sigs.truncate(1);
        ev.payload = encode_ton_evidence(&bundle).unwrap();
        assert!(matches!(
            adapter.verify(&ev, &policy),
            Err(AdapterError::ConsensusRule { ref rule }) if rule.contains("2/3")
        ));
    }

    #[test]
    fn registry_lifecycle_contradiction_slash_and_classical_scheme_tracking() {
        use crate::cross_domain::external::{
            ChallengeReward, DomainEconomics, DomainState, ExternalDomainRegistry, VersionPolicy,
        };

        let (pinned, gen1, mut bundle_b, ev_a) = build_rotated_shard_fixture();
        let prover = ev_a.submitter;
        let challenger = Address::from([0x96; 32]);

        // Equivocating Catchain Masterchain commit by rotated gen1 supermajority at mc_seqno 2050.
        let next_vhash = bundle_b.rotations[0].next_validator_list_hash;
        let shard_b = bundle_b.target_shard.as_mut().unwrap();
        shard_b.state_root = [0xDE; 32];
        bundle_b.masterchain.shard_hashes_root =
            shard_merkle_node(&shard_descr_leaf(shard_b), &shard_b.merkle_siblings[0]);
        bundle_b.masterchain.root_hash = bundle_b
            .masterchain
            .compute_root_hash("ton-mainnet", &next_vhash);
        bundle_b.masterchain.file_hash = bundle_b
            .masterchain
            .compute_file_hash(&bundle_b.masterchain.root_hash);
        let cc_msg = catchain_commit_sign_bytes(
            "ton-mainnet",
            77,
            &next_vhash,
            2_050,
            &bundle_b.masterchain.root_hash,
            &bundle_b.masterchain.file_hash,
        );
        bundle_b.catchain_sigs = gen1[0..3].iter().map(|v| v.sign(&cc_msg)).collect();
        let mut ev_b = ev_a.clone();
        ev_b.declared_root = [0xDE; 32];
        ev_b.submitter = challenger;
        ev_b.payload = encode_ton_evidence(&bundle_b).unwrap();

        let adapter =
            TonCatchainAdapter::new("ton-mainnet", Some(pinned)).with_golden(ev_a.clone());
        let policy = VerificationPolicy {
            min_depth: 1,
            require_declared_match: true,
            max_age: 1_000,
            now: 2_060,
            require_slashable: true,
        };
        let admission = admit(&adapter, &policy);
        assert!(admission.admitted);

        let econ = DomainEconomics {
            routing_ceiling_atoms: 1_000_000,
            challenge: ChallengeReward {
                bps_of_slash: 1_000,
                floor_atoms: 0,
            },
            ..DomainEconomics::default()
        };
        let req_bond = econ.required_bond_atoms();
        let mut registry = ExternalDomainRegistry::new();
        let domain = registry
            .register(
                "ton-mainnet",
                adapter.descriptor(),
                econ,
                VersionPolicy::single(adapter.descriptor().id, EVIDENCE_VERSION, 0),
                &admission,
                req_bond,
                prover,
            )
            .unwrap();
        registry.bond_prover(&domain, challenger, req_bond).unwrap();

        let att = registry.submit(&adapter, &ev_a, &policy).unwrap();
        assert_ton_shape_and_future_freshness(&adapter, &ev_a, &policy, &att);
        assert_eq!(
            registry
                .domain(&domain)
                .unwrap()
                .record
                .crypto_facts
                .count(ObservedScheme::Scheme(SchemeId::ED25519)),
            1
        );

        let conflict = adapter.verify(&ev_b, &policy).unwrap();
        assert_eq!(conflict.height, att.height);
        assert_ne!(conflict.state_root, att.state_root);
        assert!(adapter.contradicts(&att, &conflict));
        assert!(registry.submit(&adapter, &ev_b, &policy).is_err());
        registry
            .mark_faulted(&domain, "TON Catchain equivocation proof")
            .unwrap();
        assert_eq!(
            registry.domain(&domain).unwrap().record.state,
            DomainState::Faulted
        );
        let (slashed, reward) = registry
            .slash(
                &domain,
                prover,
                att.evidence_digest,
                econ.routing_ceiling_atoms,
                challenger,
            )
            .unwrap();
        assert!(slashed > 0 && reward > 0 && reward <= slashed);
        assert!(!registry
            .domain(&domain)
            .unwrap()
            .attestations
            .contains_key(&(att.height, EVIDENCE_VERSION)));
    }

    fn policy_at(now: u64) -> VerificationPolicy {
        VerificationPolicy {
            min_depth: 1,
            require_declared_match: true,
            max_age: 100,
            now,
            require_slashable: true,
        }
    }

    /// Rebuild the fixture's block over `root`, sign it with the active set and
    /// show `shard` for it.
    fn reseal(
        bundle: &mut TonCatchainEvidence,
        signers: &[TonTestKey],
        root: Hash32,
        shard: Option<TonShardProof>,
        ev: &mut RawConsensusEvidence,
    ) {
        let vhash = bundle.rotations[0].next_validator_list_hash;
        let mc = &mut bundle.masterchain;
        mc.shard_hashes_root = root;
        mc.root_hash = mc.compute_root_hash(&ev.network, &vhash);
        mc.file_hash = mc.compute_file_hash(&mc.root_hash);
        let msg = catchain_commit_sign_bytes(
            &ev.network,
            mc.catchain_seqno,
            &vhash,
            mc.mc_seqno,
            &mc.root_hash,
            &mc.file_hash,
        );
        bundle.catchain_sigs = signers.iter().take(3).map(|v| v.sign(&msg)).collect();
        ev.declared_root = shard
            .as_ref()
            .map_or(bundle.masterchain.mc_state_root, |s| s.state_root);
        bundle.target_shard = shard;
        ev.payload = encode_ton_evidence(bundle).unwrap();
    }

    fn refusal(adapter: &TonCatchainAdapter, ev: &RawConsensusEvidence) -> String {
        match adapter.verify(ev, &policy_at(2_060)) {
            Err(AdapterError::ConsensusRule { rule }) => rule,
            other => panic!("not refused by a rule: {other:?}"),
        }
    }

    /// One signed block carries the state of the Masterchain and of every
    /// shard of every workchain, and the same account id exists in all of
    /// them. Whoever brings the evidence must not get to pick.
    #[test]
    fn only_the_shard_of_the_pinned_account_speaks_for_the_domain() {
        let (pinned, keys, mut bundle, mut ev) = build_rotated_shard_fixture();
        let left = bundle.target_shard.clone().unwrap();
        let right = TonShardProof {
            shard_prefix: RIGHT_HALF,
            state_root: [0x61; 32],
            leaf_index: 1,
            ..left.clone()
        };
        let other_workchain = TonShardProof {
            workchain_id: 7,
            state_root: [0x71; 32],
            ..left.clone()
        };
        let halves = shard_merkle_node(&shard_descr_leaf(&left), &shard_descr_leaf(&right));
        let foreign = shard_merkle_node(&shard_descr_leaf(&other_workchain), &[0x9A; 32]);
        let root = shard_merkle_node(&halves, &foreign);
        let with_path = |shard: &TonShardProof, index: u64, path: [Hash32; 2]| TonShardProof {
            leaf_index: index,
            merkle_siblings: path.to_vec(),
            ..shard.clone()
        };
        let adapter = TonCatchainAdapter::new("ton-mainnet", Some(pinned.clone()));

        let own = with_path(&left, 0, [shard_descr_leaf(&right), foreign]);
        reseal(&mut bundle, &keys, root, Some(own), &mut ev);
        let att = adapter.verify(&ev, &policy_at(2_060)).unwrap();
        assert_eq!(att.state_root, left.state_root);

        for shown in [
            with_path(&right, 1, [shard_descr_leaf(&left), foreign]),
            with_path(&other_workchain, 2, [[0x9A; 32], halves]),
        ] {
            reseal(&mut bundle, &keys, root, Some(shown), &mut ev);
            assert!(refusal(&adapter, &ev).contains("does not hold the account"));
        }
        reseal(&mut bundle, &keys, root, None, &mut ev);
        assert!(refusal(&adapter, &ev).contains("shows no shard"));

        // A Masterchain account reads the Masterchain's own state, and no shard.
        let masterchain = TonCatchainAdapter::new(
            "ton-mainnet",
            Some(PinnedTonMasterchainAnchor {
                workchain_id: MASTERCHAIN_WORKCHAIN_ID,
                ..pinned
            }),
        );
        let att = masterchain.verify(&ev, &policy_at(2_060)).unwrap();
        assert_eq!(att.state_root, bundle.masterchain.mc_state_root);
        let own = with_path(&left, 0, [shard_descr_leaf(&right), foreign]);
        reseal(&mut bundle, &keys, root, Some(own), &mut ev);
        assert!(refusal(&masterchain, &ev).contains("does not hold the account"));
    }

    /// The account keeps its domain through later splits and merges.
    #[test]
    fn the_pinned_account_is_followed_through_a_split_and_a_merge() {
        let (pinned, keys, mut bundle, mut ev) = build_rotated_shard_fixture();
        let base = bundle.target_shard.clone().unwrap();
        let adapter = TonCatchainAdapter::new("ton-mainnet", Some(pinned));
        for depth in [0u32, 1, 2, 5, 32, MAX_SHARD_SPLIT_DEPTH] {
            let bits = leading_bits(ACCOUNT_PREFIX, depth);
            let shard = TonShardProof {
                shard_prefix: ((u128::from(bits) << (64 - depth)) as u64) | (1 << (63 - depth)),
                leaf_index: bits,
                merkle_siblings: vec![[0x9A; 32]; depth as usize],
                ..base.clone()
            };
            let mut root = shard_descr_leaf(&shard);
            for level in 0..depth {
                root = if (bits >> level) & 1 == 0 {
                    shard_merkle_node(&root, &[0x9A; 32])
                } else {
                    shard_merkle_node(&[0x9A; 32], &root)
                };
            }
            reseal(&mut bundle, &keys, root, Some(shard), &mut ev);
            adapter
                .verify(&ev, &policy_at(2_060))
                .unwrap_or_else(|e| panic!("depth {depth}: {e:?}"));
        }
    }

    /// A parent registered beside its own child would give one account two
    /// states. The path of a leaf says which shard it can be.
    #[test]
    fn a_shard_whose_path_does_not_spell_its_prefix_is_refused() {
        let (pinned, keys, mut bundle, mut ev) = build_rotated_shard_fixture();
        let left = bundle.target_shard.clone().unwrap();
        let adapter = TonCatchainAdapter::new("ton-mainnet", Some(pinned));

        // The left half sits where only the right half can.
        let misplaced = TonShardProof {
            leaf_index: 1,
            ..left.clone()
        };
        let root = shard_merkle_node(&left.merkle_siblings[0], &shard_descr_leaf(&misplaced));
        reseal(&mut bundle, &keys, root, Some(misplaced), &mut ev);
        let refused = adapter.verify(&ev, &policy_at(2_060)).unwrap_err();
        assert!(format!("{refused:?}").contains("does not spell"));

        // The left half stands as the whole tree, with no turn to spell it.
        let alone = TonShardProof {
            merkle_siblings: Vec::new(),
            ..left
        };
        let root = shard_descr_leaf(&alone);
        reseal(&mut bundle, &keys, root, Some(alone), &mut ev);
        let refused = adapter.verify(&ev, &policy_at(2_060)).unwrap_err();
        assert!(format!("{refused:?}").contains("does not spell"));
    }

    fn assert_ton_shape_and_future_freshness(
        adapter: &TonCatchainAdapter,
        ev: &RawConsensusEvidence,
        policy: &VerificationPolicy,
        att: &FinalityAttestation,
    ) {
        crate::domain::finality_proof_model::FinalityProofShape::from_external_attestation(
            &adapter.descriptor(),
            att,
        )
        .expect("stake-weighted TON Catchain attestation must satisfy FinalityProofShape");
        let mut future_policy = policy.clone();
        future_policy.max_age = 1_000;
        future_policy.now = att.height.saturating_sub(1);
        assert!(
            matches!(
                adapter.verify(ev, &future_policy),
                Err(AdapterError::Stale { .. })
            ),
            "future-dated Masterchain seqno above policy.now must fail closed when max_age > 0"
        );
    }

    #[test]
    fn a_key_block_rotation_that_does_not_extend_the_window_is_refused() {
        let net = "ton-mainnet";
        let gen0 = [
            TonTestKey::new(51, 40),
            TonTestKey::new(52, 35),
            TonTestKey::new(53, 25),
        ];
        let gen1 = [
            TonTestKey::new(61, 40),
            TonTestKey::new(62, 35),
            TonTestKey::new(63, 25),
        ];
        let pinned = PinnedTonMasterchainAnchor {
            key_block_seqno: 1_000,
            utime_since: 10_000,
            utime_until: 20_000,
            workchain_id: 0,
            account_prefix: ACCOUNT_PREFIX,
            validators: gen0.iter().map(TonTestKey::validator).collect(),
        };
        let next_vals: Vec<TonValidator> = gen1.iter().map(TonTestKey::validator).collect();
        // The rotation starts inside the pinned window but ends before it does.
        let next_vhash = compute_validator_list_hash(12_000, 18_000, &next_vals);
        let rot_msg = key_block_rotation_sign_bytes(net, 1_000, 2_000, 12_000, 18_000, &next_vhash);
        let rotation = KeyBlockRotation {
            new_key_block_seqno: 2_000,
            utime_since: 12_000,
            utime_until: 18_000,
            next_validators: next_vals,
            next_validator_list_hash: next_vhash,
            prev_committee_sigs: gen0.iter().take(2).map(|k| k.sign(&rot_msg)).collect(),
        };
        let mut mc = TonMasterchainBlock {
            key_block_seqno: 2_000,
            catchain_seqno: 88,
            mc_seqno: 2_010,
            gen_utime: 15_000,
            prev_root_hash: [0x11; 32],
            mc_state_root: [0x22; 32],
            mc_tx_root: [0x33; 32],
            mc_event_root: [0x44; 32],
            shard_hashes_root: [0x55; 32],
            root_hash: [0; 32],
            file_hash: [0; 32],
        };
        mc.root_hash = mc.compute_root_hash(net, &next_vhash);
        mc.file_hash = mc.compute_file_hash(&mc.root_hash);
        let cc_msg =
            catchain_commit_sign_bytes(net, 88, &next_vhash, 2_010, &mc.root_hash, &mc.file_hash);
        let bundle = TonCatchainEvidence {
            rotations: vec![rotation],
            masterchain: mc,
            catchain_sigs: gen1.iter().take(2).map(|k| k.sign(&cc_msg)).collect(),
            target_shard: None,
        };
        let ev = RawConsensusEvidence {
            adapter: AdapterId::from_name(ADAPTER_NAME),
            evidence_version: EVIDENCE_VERSION,
            network: net.into(),
            payload: encode_ton_evidence(&bundle).unwrap(),
            declared_height: 2_010,
            declared_root: [0x22; 32],
            submitter: Address::from([0x07; 32]),
        };
        let adapter = TonCatchainAdapter::new(net, Some(pinned));
        let policy = VerificationPolicy {
            min_depth: 1,
            require_declared_match: true,
            max_age: 100,
            now: 2_020,
            require_slashable: true,
        };
        assert!(matches!(
            adapter.verify(&ev, &policy),
            Err(AdapterError::ConsensusRule { ref rule }) if rule.contains("utime_until")
        ));
    }

    /// The family's row of the shared adapter card.
    pub(crate) fn card() -> crate::tests::external_adapter_cards::Card {
        let (pinned, _, _, golden) = build_rotated_shard_fixture();
        let policy = VerificationPolicy {
            min_depth: 1,
            require_declared_match: true,
            max_age: 100,
            now: 2_060,
            require_slashable: true,
        };
        crate::tests::external_adapter_cards::Card {
            spec: crate::cross_domain::external::intake::AdapterSpec::TonCatchainBft {
                network: golden.network.clone(),
                pinned: Some(pinned),
            },
            policy,
            golden,
        }
    }
}
