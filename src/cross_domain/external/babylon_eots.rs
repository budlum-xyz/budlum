//! Babylon / BTC-restaking EOTS finality: the adapter for a chain whose
//! finality votes are EOTS-signed - an extractable one-time signature over a
//! Bitcoin checkpoint.
//!
//! WIRING: this adapter is admitted by `super::selftest::admit` and
//!   reached through `super::registry::ExternalDomainRegistry` once a
//!   registration names `babylon_eots::eots_adapter_id`; the dispatch table
//!   that maps an incoming envelope to an adapter is `super::intake`'s, and
//!   the entry there lands with the registry's Babylon domain record.
//!
//! # The target system, in its own terms
//!
//! Babylon lets Bitcoin holders stake their coins on a proof-of-stake chain.
//! The finality provider of each epoch signs one *epoch vote* with an EOTS
//! key: a key that is published at the start of the epoch, before anybody
//! knows which checkpoint the epoch will land on. Signing two conflicting
//! epoch votes under that key reveals the key to anybody who sees both, which
//! is what makes the stake behind it slashable without a court.
//!
//! # What this adapter verifies
//!
//! 1. The evidence decodes in full (bincode, fixint, trailing bytes refused,
//!    512 KiB cap) and names this adapter, this network, and a version this
//!    adapter reads.
//! 2. The epoch vote is a **BIP340 Schnorr** signature under an x-only
//!    secp256k1 key over a domain-tagged message that commits, in order, to
//!    the external network, the finality provider, the Budlum chain id, the
//!    external block height, the epoch, the state root, the Bitcoin
//!    checkpoint (block hash, height, MMR root) and the key itself. Every
//!    field of a vote but its signature is under that signature.
//! 3. The EOTS key the vote is signed under is the key that was announced for
//!    that epoch in the pinned registration. A vote under a key nobody
//!    announced is a vote by nobody.
//! 4. When the domain has a Bitcoin weak-subjectivity anchor, the checkpoint
//!    the vote names must be **at least `required_confirmations` blocks below
//!    the anchored tip**. The anchor is the operator's statement of how much
//!    Bitcoin work exists; a checkpoint inside the confirmation window is not
//!    buried by it, and is refused rather than graded.
//! 5. A vote that carries a post-quantum half is refused: its profile is
//!    retired and nothing would check it. A caller that requires bonded
//!    backing ([`VerificationPolicy::require_slashable`]) is refused as well,
//!    because no signature here is backed by a bond this chain can take.
//! 6. Two conflicting epoch votes by one provider (same height, same epoch,
//!    different state root or different checkpoint) produce
//!    [`EotsEquivocationProof`]: both messages, both signatures, and the key,
//!    under one digest. Any holder can check it without trusting this
//!    adapter.
//!
//! # What it does not do
//!
//! - **No key extraction.** Two BIP340 signatures over one message under one
//!   nonce cannot be solved for the key: the challenge is identical, so the
//!   two equations are dependent. Extraction needs two signatures over two
//!   *different* messages that reused one nonce, and a BIP340 verifier cannot
//!   tell that case from two honest signatures over two different messages -
//!   the nonce is not on the wire. So the adapter produces verifiable
//!   equivocation evidence and lets the registry's bond do the slashing; it
//!   never claims a secret it did not derive.
//! - **No Bitcoin SPV.** The MMR root and the checkpoint hash are taken as the
//!   target chain committed to them; proving them against Bitcoin's header
//!   chain is `super::bitcoin_spv`'s job. A second, unreviewed SPV inside
//!   this adapter would be exactly the drift that module exists to prevent.
//! - **No slashing.** The adapter reports; the registry prices.
//! - **No default confirmation depth.** The number enforced is the one in the
//!   domain's anchor. Without an anchor the adapter says so rather than
//!   assuming six.

use crate::cross_domain::external::selftest::{
    BytePatch, ExpectedRefusal, FaultProbe, RefusalKind,
};
use crate::cross_domain::external::spec::{
    AdapterDescriptor, AdapterError, AdapterId, DomainKey, ExternalFinalityAdapter,
    FinalityAttestation, FinalityKind, RawConsensusEvidence, SecurityBacking, TimeUnit, TrustModel,
    VerificationPolicy,
};
use crate::crypto::facts::ObservedScheme;
use crate::domain::types::Hash32;
use k256::schnorr::signature::Verifier;
use k256::schnorr::{Signature as SchnorrSignature, VerifyingKey as SchnorrVerifyingKey};
use serde::{Deserialize, Serialize};

/// A ceiling on the encoded payload, checked before deserialization.
pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024;

/// A ceiling on the votes one payload may carry: one vote, or an
/// equivocation pair. A payload with more is a shape this adapter does not
/// read, and refusing it is cheaper than reading it.
pub const MAX_VOTES: usize = 2;

/// A BIP340 Schnorr signature is 64 bytes.
pub const SCHNORR_SIGNATURE_LEN: usize = 64;

/// An x-only secp256k1 public key is 32 bytes.
pub const SCHNORR_PUBLIC_KEY_LEN: usize = 32;

/// The adapter's canonical name. Single source of truth for both the
/// [`AdapterId`] a registration names and the descriptor's `name`, so a
/// reader can check the two agree.
pub const EOTS_ADAPTER_NAME: &str = "babylon-eots-restaking-finality";

/// The adapter id, derived from its name so anybody can check that a
/// registration means what it says.
#[must_use]
pub fn eots_adapter_id() -> AdapterId {
    AdapterId::from_name(EOTS_ADAPTER_NAME)
}

/// The evidence version this adapter reads.
pub const EVIDENCE_VERSION: u32 = 1;

/// The adapter's own version. Bumped when the reading changes, never when the
/// evidence format does.
pub const ADAPTER_VERSION: u32 = 1;

/// `BDLM_*` domain tag prefixed to every epoch-vote message. A signature made
/// for any other protocol under the same key does not verify here.
pub const EPOCH_VOTE_TAG: &[u8] = b"BDLM_BABYLON_EOTS_VOTE_V2";

/// The one length an epoch-vote message has: the tag, six 32-byte fields and
/// four 8-byte numbers.
const EPOCH_VOTE_MESSAGE_LEN: usize = EPOCH_VOTE_TAG.len() + 32 * 6 + 8 * 4;

/// `BDLM_*` domain tag prefixed to the equivocation digest.
pub const EQUIVOCATION_TAG: &[u8] = b"BDLM_BABYLON_EOTS_EQUIVOCATION_V1";

/// The Bitcoin checkpoint an epoch vote covers.
///
/// Babylon periodic checkpointing commits to an MMR of Bitcoin headers; the
/// vote names the checkpoint block and that MMR root, so a vote for another
/// checkpoint is a vote for another Bitcoin history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcCheckpoint {
    /// The Bitcoin block hash the checkpoint is anchored at.
    pub block_hash: [u8; 32],
    /// That block's height, in Bitcoin's own numbering.
    pub btc_height: u64,
    /// The MMR root of the headers the checkpoint commits to.
    pub mmr_root: [u8; 32],
}

/// An x-only (BIP340) EOTS public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EotsPublicKey {
    /// The 32-byte x coordinate.
    pub x_only: [u8; SCHNORR_PUBLIC_KEY_LEN],
}

impl EotsPublicKey {
    /// Whether the bytes are the x coordinate of a real secp256k1 point. A
    /// key that is not a point cannot have signed anything, and refusing it
    /// here keeps the curve error out of the signature check.
    #[must_use]
    pub fn is_on_curve(&self) -> bool {
        SchnorrVerifyingKey::from_slice(&self.x_only).is_ok()
    }
}

/// The optional post-quantum half of an epoch vote: disabled signature profile over the same
/// message bytes the EOTS half signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostQuantumHalf {
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// One finality provider's epoch vote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EotsVote {
    /// The finality provider this vote belongs to.
    pub provider: [u8; 32],
    /// The Budlum network's chain id, bound into the message so the vote
    /// cannot be replayed on another chain.
    pub chain_id: u64,
    /// The external chain height the vote finalises.
    pub height: u64,
    /// The Babylon epoch the vote was cast in.
    pub epoch: u64,
    /// The state root at `height`.
    pub state_root: [u8; 32],
    /// The Bitcoin checkpoint the finality is anchored to.
    pub checkpoint: BtcCheckpoint,
    /// The EOTS key the vote is signed under.
    pub eots_key: EotsPublicKey,
    /// The 64-byte BIP340 signature over [`epoch_vote_message`].
    pub signature: Vec<u8>,
    /// The optional disabled signature profile half over the same message.
    #[serde(default)]
    pub post_quantum: Option<PostQuantumHalf>,
}

/// The wire shape of one EOTS evidence envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EotsEvidence {
    /// The Budlum chain id every vote in the envelope was cast for.
    pub chain_id: u64,
    /// One vote, or two conflicting votes by one provider.
    pub votes: Vec<EotsVote>,
}

/// The external network as a vote names it: a digest, so the message keeps
/// its fixed width whatever the label is.
fn network_digest(network: &str) -> [u8; 32] {
    crate::core::hash::hash_fields_bytes(&[EPOCH_VOTE_TAG, network.as_bytes()])
}

/// The exact bytes `vote` signs on `network`: every field of the vote but its
/// signature.
///
/// Every field is fixed width, so no field boundary can be shifted and no two
/// distinct votes produce the same message.
#[must_use]
pub fn epoch_vote_message(network: &str, vote: &EotsVote) -> Vec<u8> {
    let mut message = Vec::with_capacity(EPOCH_VOTE_MESSAGE_LEN);
    message.extend_from_slice(EPOCH_VOTE_TAG);
    message.extend_from_slice(&network_digest(network));
    message.extend_from_slice(&vote.provider);
    message.extend_from_slice(&vote.chain_id.to_le_bytes());
    message.extend_from_slice(&vote.height.to_le_bytes());
    message.extend_from_slice(&vote.epoch.to_le_bytes());
    message.extend_from_slice(&vote.state_root);
    message.extend_from_slice(&vote.checkpoint.block_hash);
    message.extend_from_slice(&vote.checkpoint.btc_height.to_le_bytes());
    message.extend_from_slice(&vote.checkpoint.mmr_root);
    message.extend_from_slice(&vote.eots_key.x_only);
    message
}

/// Verify a BIP340 signature over `message` under an x-only key.
///
/// # Errors
///
/// A reason naming which check failed: a key that is not a curve point, a
/// signature that is not a well-formed BIP340 signature, or a signature that
/// does not verify. Never a silent acceptance.
pub fn verify_schnorr(
    message: &[u8],
    signature: &[u8],
    x_only: &[u8; SCHNORR_PUBLIC_KEY_LEN],
) -> Result<(), String> {
    let signature_bytes: [u8; SCHNORR_SIGNATURE_LEN] = signature
        .try_into()
        .map_err(|_| format!("the signature is {} bytes, not 64", signature.len()))?;
    let verifying_key = SchnorrVerifyingKey::from_slice(x_only)
        .map_err(|_| "the EOTS public key is not a secp256k1 point".to_string())?;
    let signature = SchnorrSignature::from_bytes(&signature_bytes)
        .map_err(|_| "the EOTS signature is not a well-formed BIP340 signature".to_string())?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| "the EOTS signature does not verify over the epoch-vote message".to_string())
}

/// Verifiable evidence that one provider signed two conflicting epoch votes.
///
/// The two messages, both signatures and the key travel together under one
/// digest, so a slasher checks the same bytes this adapter checked. The proof
/// is deliberately *not* a secret key: see the module docs for why two
/// signatures cannot reveal one here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EotsEquivocationProof {
    /// The provider whose votes conflict.
    pub provider: [u8; 32],
    /// The EOTS key both votes are signed under.
    pub eots_key: [u8; SCHNORR_PUBLIC_KEY_LEN],
    /// The two domain-tagged messages that were signed.
    pub first_message: Vec<u8>,
    pub second_message: Vec<u8>,
    /// Both signatures over their own message.
    pub first_signature: Vec<u8>,
    pub second_signature: Vec<u8>,
    /// The two state roots, so a reader sees the conflict without decoding
    /// the messages.
    pub first_state_root: [u8; 32],
    pub second_state_root: [u8; 32],
    /// The two checkpoints. A conflict over the checkpoint alone is still a
    /// conflict: it is one claim about Bitcoin's history.
    pub first_checkpoint: BtcCheckpoint,
    pub second_checkpoint: BtcCheckpoint,
    /// `H(EQUIVOCATION_TAG || provider || key || len-prefixed messages and
    /// signatures || both claims)`, so the evidence cannot be re-encoded into
    /// a second event.
    pub proof_digest: [u8; 32],
}

impl EotsEquivocationProof {
    /// Recompute the digest from the proof's own fields.
    #[must_use]
    pub fn recomputed_digest(&self) -> [u8; 32] {
        let mut acc = Vec::with_capacity(512);
        acc.extend_from_slice(EQUIVOCATION_TAG);
        acc.extend_from_slice(&self.provider);
        acc.extend_from_slice(&self.eots_key);
        for bytes in [
            &self.first_message,
            &self.second_message,
            &self.first_signature,
            &self.second_signature,
        ] {
            acc.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            acc.extend_from_slice(bytes);
        }
        acc.extend_from_slice(&self.first_state_root);
        acc.extend_from_slice(&self.second_state_root);
        for checkpoint in [&self.first_checkpoint, &self.second_checkpoint] {
            acc.extend_from_slice(&checkpoint.block_hash);
            acc.extend_from_slice(&checkpoint.btc_height.to_le_bytes());
            acc.extend_from_slice(&checkpoint.mmr_root);
        }
        crate::core::hash::hash_fields_bytes(&[&acc])
    }

    /// Whether the two signed messages differ. Two identical messages are one
    /// claim, not equivocation.
    #[must_use]
    pub fn messages_differ(&self) -> bool {
        self.first_message != self.second_message
    }

    /// Check the proof with nothing but the proof: both signatures must
    /// verify under the named key over the named messages, the messages must
    /// differ, both messages must decode as canonical epoch-vote statements
    /// by the named provider for the same network and the same non-zero
    /// `(chain_id, height, epoch)`, bound to the proof's state roots,
    /// checkpoints, and EOTS key, and the digest must be the one the fields
    /// produce.
    ///
    /// # Errors
    ///
    /// The reason the proof does not hold.
    pub fn check(&self) -> Result<(), String> {
        if self.provider.iter().all(|b| *b == 0) {
            return Err("the equivocation proof names an all-zero finality provider".to_string());
        }
        if !self.messages_differ() {
            return Err("the two votes sign the same message: not an equivocation".to_string());
        }
        let first = parse_epoch_vote_message(&self.first_message)
            .map_err(|reason| format!("first vote message: {reason}"))?;
        let second = parse_epoch_vote_message(&self.second_message)
            .map_err(|reason| format!("second vote message: {reason}"))?;
        if first.network_digest != second.network_digest {
            return Err("the two votes were cast on different external networks".to_string());
        }
        if first.provider != self.provider || second.provider != self.provider {
            return Err(
                "the signed messages do not name the proof's finality provider".to_string(),
            );
        }
        if first.chain_id != second.chain_id
            || first.height != second.height
            || first.epoch != second.epoch
        {
            return Err(
                "the two votes do not target the same (chain_id, height, epoch)".to_string(),
            );
        }
        if first.eots_key != self.eots_key || second.eots_key != self.eots_key {
            return Err("the signed messages do not bind to the proof's EOTS key".to_string());
        }
        if first.state_root != self.first_state_root
            || second.state_root != self.second_state_root
            || first.checkpoint != self.first_checkpoint
            || second.checkpoint != self.second_checkpoint
        {
            return Err(
                "the proof's state_root or checkpoint fields do not match the signed messages"
                    .to_string(),
            );
        }
        if self.first_state_root == self.second_state_root
            && self.first_checkpoint == self.second_checkpoint
        {
            return Err(
                "the two votes carry identical state_root and checkpoint claims".to_string(),
            );
        }
        verify_schnorr(&self.first_message, &self.first_signature, &self.eots_key)
            .map_err(|reason| format!("first vote: {reason}"))?;
        verify_schnorr(&self.second_message, &self.second_signature, &self.eots_key)
            .map_err(|reason| format!("second vote: {reason}"))?;
        if self.proof_digest != self.recomputed_digest() {
            return Err("the proof digest is not the digest of its own fields".to_string());
        }
        Ok(())
    }
}

struct ParsedEpochVoteMessage {
    network_digest: [u8; 32],
    provider: [u8; 32],
    chain_id: u64,
    height: u64,
    epoch: u64,
    state_root: [u8; 32],
    checkpoint: BtcCheckpoint,
    eots_key: [u8; SCHNORR_PUBLIC_KEY_LEN],
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn read_arr32(bytes: &[u8], offset: usize) -> Option<[u8; 32]> {
    let slice = bytes.get(offset..offset.checked_add(32)?)?;
    slice.try_into().ok()
}

fn parse_epoch_vote_message(message: &[u8]) -> Result<ParsedEpochVoteMessage, String> {
    if message.len() != EPOCH_VOTE_MESSAGE_LEN {
        return Err(format!(
            "epoch-vote message is {} bytes, not the canonical {EPOCH_VOTE_MESSAGE_LEN} bytes",
            message.len()
        ));
    }
    let body = message
        .strip_prefix(EPOCH_VOTE_TAG)
        .ok_or_else(|| "epoch-vote message does not start with EPOCH_VOTE_TAG".to_string())?;
    let network_digest = read_arr32(body, 0).ok_or_else(|| "missing network".to_string())?;
    let provider = read_arr32(body, 32).ok_or_else(|| "missing provider".to_string())?;
    let chain_id = read_u64_le(body, 64).ok_or_else(|| "missing chain_id".to_string())?;
    let height = read_u64_le(body, 72).ok_or_else(|| "missing height".to_string())?;
    let epoch = read_u64_le(body, 80).ok_or_else(|| "missing epoch".to_string())?;
    let state_root = read_arr32(body, 88).ok_or_else(|| "missing state_root".to_string())?;
    let block_hash = read_arr32(body, 120).ok_or_else(|| "missing block_hash".to_string())?;
    let btc_height = read_u64_le(body, 152).ok_or_else(|| "missing btc_height".to_string())?;
    let mmr_root = read_arr32(body, 160).ok_or_else(|| "missing mmr_root".to_string())?;
    let eots_key = read_arr32(body, 192).ok_or_else(|| "missing eots_key".to_string())?;
    if chain_id == 0 || height == 0 || btc_height == 0 {
        return Err(
            "epoch-vote message carries a zero chain_id, height, or btc_height".to_string(),
        );
    }
    if state_root.iter().all(|b| *b == 0)
        || block_hash.iter().all(|b| *b == 0)
        || mmr_root.iter().all(|b| *b == 0)
    {
        return Err(
            "epoch-vote message carries an all-zero state_root, block_hash, or mmr_root"
                .to_string(),
        );
    }
    Ok(ParsedEpochVoteMessage {
        network_digest,
        provider,
        chain_id,
        height,
        epoch,
        state_root,
        checkpoint: BtcCheckpoint {
            block_hash,
            btc_height,
            mmr_root,
        },
        eots_key,
    })
}

/// The Bitcoin weak-subjectivity anchor a domain is registered with: the most
/// recent Bitcoin block the operator has verified, and how deep a checkpoint
/// must be below it to count as buried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcWeakSubjectivityAnchor {
    pub tip_block_hash: [u8; 32],
    pub tip_height: u64,
    pub required_confirmations: u64,
}

impl BtcWeakSubjectivityAnchor {
    /// The lowest Bitcoin height a vote's checkpoint may name and still be
    /// buried by this anchor.
    ///
    /// WIRING: the admission report prints this bound beside the anchor, and
    /// the registry's rejection reason quotes it.
    #[must_use]
    pub const fn minimum_checkpoint_height(&self) -> u64 {
        self.tip_height.saturating_sub(self.required_confirmations)
    }
}

/// What shipping a default depth would mean, said once.
///
/// Babylon's own mainnet guidance is six Bitcoin blocks, and this constant
/// records that. The adapter does **not** read it: a default that fires when
/// the operator forgot an anchor would be the adapter inventing Bitcoin work
/// on the operator's behalf. It exists so tests and registrations can name
/// the number they mean.
pub const DEFAULT_REQUIRED_BTC_CONFIRMATIONS: u64 = 6;

impl EotsEvidence {
    /// Decode a payload.
    ///
    /// # Errors
    ///
    /// [`AdapterError::Malformed`] for a payload above the cap, one that does
    /// not decode, or one with trailing bytes.
    pub fn decode(payload: &[u8]) -> Result<Self, AdapterError> {
        use bincode::Options;
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(AdapterError::Malformed {
                offset: MAX_PAYLOAD_BYTES,
                reason: format!(
                    "payload is {} bytes, above the {MAX_PAYLOAD_BYTES}-byte cap",
                    payload.len()
                ),
            });
        }
        let byte_limit = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        bincode::options()
            .with_fixint_encoding()
            .with_limit(byte_limit)
            .reject_trailing_bytes()
            .deserialize(payload)
            .map_err(|e| AdapterError::Malformed {
                offset: 0,
                reason: format!("payload does not decode: {e}"),
            })
    }

    /// Encode a payload.
    ///
    /// # Errors
    ///
    /// A serialization failure, or an encoding above the cap.
    pub fn encode(&self) -> Result<Vec<u8>, AdapterError> {
        let bytes = bincode::serialize(self).map_err(|e| AdapterError::Malformed {
            offset: 0,
            reason: format!("payload does not encode: {e}"),
        })?;
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(AdapterError::Malformed {
                offset: MAX_PAYLOAD_BYTES,
                reason: format!("encoded payload is {} bytes", bytes.len()),
            });
        }
        Ok(bytes)
    }

    /// Every shape rule, checked before any signature.
    ///
    /// # Errors
    ///
    /// [`AdapterError::ConsensusRule`] naming the rule that failed.
    pub fn validate_shape(&self) -> Result<(), AdapterError> {
        if self.chain_id == 0 {
            return Err(rule("the evidence carries a zero chain id"));
        }
        if self.votes.is_empty() {
            return Err(rule("the evidence carries no vote"));
        }
        if self.votes.len() > MAX_VOTES {
            return Err(rule(format!(
                "the evidence carries {} votes, above the {MAX_VOTES} cap",
                self.votes.len()
            )));
        }
        for (index, vote) in self.votes.iter().enumerate() {
            if vote.chain_id != self.chain_id {
                return Err(rule(format!(
                    "vote {index} names chain id {} but the envelope is for {}",
                    vote.chain_id, self.chain_id
                )));
            }
            if vote.provider.iter().all(|b| *b == 0) {
                return Err(rule(format!(
                    "vote {index} carries an all-zero finality provider"
                )));
            }
            if vote.height == 0 {
                return Err(rule(format!("vote {index} carries height 0")));
            }
            if vote.state_root.iter().all(|b| *b == 0) {
                return Err(rule(format!("vote {index} carries an all-zero state root")));
            }
            if vote.checkpoint.block_hash.iter().all(|b| *b == 0) {
                return Err(rule(format!(
                    "vote {index} names an all-zero Bitcoin checkpoint"
                )));
            }
            if vote.checkpoint.mmr_root.iter().all(|b| *b == 0) {
                return Err(rule(format!("vote {index} carries an all-zero MMR root")));
            }
            if vote.signature.len() != SCHNORR_SIGNATURE_LEN {
                return Err(rule(format!(
                    "vote {index} carries a {}-byte EOTS signature, not the {SCHNORR_SIGNATURE_LEN} bytes of BIP340",
                    vote.signature.len()
                )));
            }
            if vote.signature.iter().all(|b| *b == 0) {
                // An all-zero signature is not a signature that happens to
                // fail the curve: it is a placeholder, and calling it a crypto
                // failure would hide that the vote was never signed at all.
                return Err(rule(format!(
                    "vote {index} carries an all-zero EOTS signature"
                )));
            }
            if !vote.eots_key.is_on_curve() {
                return Err(rule(format!(
                    "vote {index} names an EOTS key that is not a secp256k1 point"
                )));
            }
            if vote.post_quantum.is_some() {
                // The post-quantum half named a signature profile that is
                // retired: no signature in it verifies, so a vote carrying
                // one is refused by its shape instead of read further.
                return Err(rule(format!(
                    "vote {index} carries a post-quantum half in the retired signature profile"
                )));
            }
        }
        if self.votes.len() == 2 && self.votes[0].provider != self.votes[1].provider {
            return Err(rule(
                "the two votes name different finality providers, which is not one provider's equivocation",
            ));
        }
        Ok(())
    }

    /// The conflicting pair, when the envelope carries one: same provider,
    /// same height, same epoch, and a different state root or checkpoint.
    #[must_use]
    pub fn conflict(&self) -> Option<(&EotsVote, &EotsVote)> {
        let [first, second] = self.votes.as_slice() else {
            return None;
        };
        if first.provider != second.provider
            || first.height != second.height
            || first.epoch != second.epoch
        {
            return None;
        }
        let differs = first.state_root != second.state_root
            || first.checkpoint.block_hash != second.checkpoint.block_hash
            || first.checkpoint.btc_height != second.checkpoint.btc_height
            || first.checkpoint.mmr_root != second.checkpoint.mmr_root;
        differs.then_some((first, second))
    }
}

/// The Babylon / BTC-restaking EOTS adapter.
#[derive(Debug, Clone)]
pub struct BabylonEotsAdapter {
    descriptor: AdapterDescriptor,
    network: String,
    chain_id: u64,
    /// The EOTS key announced for each epoch, as the pinned registration
    /// recorded it. An epoch nobody announced a key for has no provider.
    epoch_keys: Vec<(u64, EotsPublicKey)>,
    /// The anchor, when the operator supplied one.
    anchor: Option<BtcWeakSubjectivityAnchor>,
    golden: Option<RawConsensusEvidence>,
}

impl BabylonEotsAdapter {
    /// A descriptor for a Babylon domain on `network` at `chain_id`, with no
    /// epoch keys and no anchor: it refuses every vote until both are
    /// supplied, which is the honest starting state.
    #[must_use]
    pub fn new(network: &str, chain_id: u64) -> Self {
        Self {
            descriptor: AdapterDescriptor {
                id: eots_adapter_id(),
                name: EOTS_ADAPTER_NAME.to_string(),
                adapter_version: ADAPTER_VERSION,
                accepted_evidence_versions: vec![EVIDENCE_VERSION],
                consensus_kind: "babylon-btc-restaking-eots".to_string(),
                finality_kind: FinalityKind::EconomicFinality,
                required_depth: 1,
                time_unit: TimeUnit::Epoch,
                trust_model: TrustModel::HonestMajority { set_size: 1 },
            },
            network: network.to_string(),
            chain_id,
            epoch_keys: Vec::new(),
            anchor: None,
            golden: None,
        }
    }

    /// Pin the EOTS key announced for `epoch`.
    ///
    /// WIRING: the registration pins the announcement table from the domain
    /// record; no production line builds one yet.
    #[must_use]
    pub fn with_epoch_key(mut self, epoch: u64, key: EotsPublicKey) -> Self {
        self.epoch_keys.push((epoch, key));
        self
    }

    /// Pin the Bitcoin weak-subjectivity anchor.
    ///
    /// WIRING: the registration pins the anchor from the domain record; no
    /// production line builds one yet.
    #[must_use]
    pub const fn with_anchor(mut self, anchor: BtcWeakSubjectivityAnchor) -> Self {
        self.anchor = Some(anchor);
        self
    }

    /// Attach the known-good sample, which turns on the byte-level fault
    /// probe that needs one and lets [`super::selftest::admit`] prove the
    /// adapter accepts what it should.
    #[must_use]
    pub fn with_golden(mut self, golden: RawConsensusEvidence) -> Self {
        self.golden = Some(golden);
        self
    }

    /// The network this adapter is pinned to.
    #[must_use]
    pub fn network(&self) -> &str {
        &self.network
    }

    /// The EOTS key announced for `epoch`, if any.
    ///
    /// WIRING: read by the registry when it records which provider vouched for
    /// an epoch, and by `verify_evidence` below.
    #[must_use]
    pub fn announced_key(&self, epoch: u64) -> Option<EotsPublicKey> {
        self.epoch_keys
            .iter()
            .find(|(announced, _)| *announced == epoch)
            .map(|(_, key)| *key)
    }

    /// Whether the caller's policy requires a post-quantum half.
    ///
    /// `require_slashable` is the only policy field that speaks to backing, and
    /// it is the closest thing the contract has to "I will not accept a
    /// classical-only claim". The mapping lives here, in one place, instead of
    /// being re-inferred at every call site.
    #[must_use]
    pub const fn requires_post_quantum(policy: &VerificationPolicy) -> bool {
        policy.require_slashable
    }

    /// Verify one evidence envelope.
    ///
    /// Returns the attestation for the first vote and, when the envelope
    /// carries a conflicting pair, the equivocation proof a slasher checks.
    ///
    /// # Errors
    ///
    /// Any [`AdapterError`]; every branch refuses rather than approximates.
    pub fn verify_evidence(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<(FinalityAttestation, Option<EotsEquivocationProof>), AdapterError> {
        if evidence.adapter != self.descriptor.id {
            return Err(AdapterError::WrongAdapter {
                expected: self.descriptor.name.clone(),
                found: hex::encode(evidence.adapter.as_bytes()),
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
                rule: "BabylonEotsAdapter network identifier must not be empty".into(),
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
        if policy.min_depth > self.descriptor.required_depth {
            return Err(AdapterError::InsufficientDepth {
                observed: self.descriptor.required_depth,
                required: policy.min_depth,
            });
        }

        let anchor = self.anchor.as_ref().ok_or_else(|| {
            rule("no Bitcoin weak-subjectivity anchor is pinned for this Babylon domain")
        })?;
        if anchor.required_confirmations == 0 {
            return Err(rule(
                "pinned Bitcoin weak-subjectivity anchor must require at least 1 confirmation",
            ));
        }

        let decoded = EotsEvidence::decode(&evidence.payload)?;
        decoded.validate_shape()?;
        if decoded.chain_id != self.chain_id {
            return Err(rule(format!(
                "evidence chain id {} is not the pinned chain id {}",
                decoded.chain_id, self.chain_id
            )));
        }
        if decoded.votes.len() == 2 && decoded.conflict().is_none() {
            return Err(rule(
                "a two-vote evidence bundle must carry two conflicting votes for the same provider, height, and epoch",
            ));
        }

        let requires_pq = Self::requires_post_quantum(policy);
        for (index, vote) in decoded.votes.iter().enumerate() {
            let announced = self.announced_key(vote.epoch).ok_or_else(|| {
                rule(format!(
                    "vote {index} is cast in epoch {} and no EOTS key was announced for it",
                    vote.epoch
                ))
            })?;
            if announced.x_only != vote.eots_key.x_only {
                return Err(rule(format!(
                    "vote {index} is signed under a key the epoch {} announcement does not name",
                    vote.epoch
                )));
            }
            Self::check_buried(index, vote, anchor)?;
            if requires_pq {
                // No vote carries a post-quantum half (its profile is
                // retired), so a caller that requires one gets none.
                return Err(AdapterError::UnslashableBacking);
            }
            let message = epoch_vote_message(&self.network, vote);
            verify_schnorr(&message, &vote.signature, &vote.eots_key.x_only).map_err(|reason| {
                AdapterError::Crypto {
                    what: format!("vote {index}: {reason}"),
                }
            })?;
        }

        if policy.require_declared_match {
            if evidence.declared_height != decoded.votes[0].height {
                return Err(AdapterError::DeclarationMismatch { field: "height" });
            }
            if evidence.declared_root != decoded.votes[0].state_root {
                return Err(AdapterError::DeclarationMismatch {
                    field: "state_root",
                });
            }
        }

        if policy.max_age != 0 {
            // Age is measured in epochs, the unit `finalized_at` is in, and a
            // vote from the future is as stale as one from the past: it can no
            // longer be aged, and accepting it would let a provider pre-date a
            // claim.
            let epoch = decoded.votes[0].epoch;
            let age = if epoch > policy.now {
                return Err(AdapterError::Stale {
                    age: epoch - policy.now,
                    max_age: policy.max_age,
                });
            } else {
                policy.now - epoch
            };
            if age > policy.max_age {
                return Err(AdapterError::Stale {
                    age,
                    max_age: policy.max_age,
                });
            }
        }

        let attestation = self.attest(evidence, &decoded.votes[0]);
        let proof = decoded
            .conflict()
            .map(|(first, second)| equivocation_proof(&self.network, first, second));
        Ok((attestation, proof))
    }

    /// The weak-subjectivity inequality, as one named check.
    ///
    /// # Errors
    ///
    /// [`AdapterError::ConsensusRule`] when the checkpoint is above the
    /// anchored tip or inside the confirmation window.
    fn check_buried(
        index: usize,
        vote: &EotsVote,
        anchor: &BtcWeakSubjectivityAnchor,
    ) -> Result<(), AdapterError> {
        let btc_height = vote.checkpoint.btc_height;
        if btc_height > anchor.tip_height {
            return Err(rule(format!(
                "vote {index} names Bitcoin checkpoint {btc_height}, above the anchored tip {}",
                anchor.tip_height
            )));
        }
        let depth = anchor.tip_height - btc_height;
        if depth < anchor.required_confirmations {
            return Err(rule(format!(
                "vote {index} names Bitcoin checkpoint {btc_height} only {depth} blocks below the anchored tip {}, below the required {}",
                anchor.tip_height, anchor.required_confirmations
            )));
        }
        Ok(())
    }

    /// The attestation a verified vote produces.
    fn attest(&self, evidence: &RawConsensusEvidence, vote: &EotsVote) -> FinalityAttestation {
        let total_weight = u128::from(
            self.anchor
                .map_or(0, |anchor| anchor.required_confirmations),
        );
        // This domain's slashing guarantee is key extraction: an equivocating
        // finality provider reveals its EOTS secret and the Bitcoin stake is
        // taken. The guarantee is only as strong as the BIP340 signature that
        // would have to be forged to fake the equivocation, and no vote carries
        // a post-quantum half (its profile is retired), so the attestation is
        // never reported slashable here even though the remote protocol calls
        // the stake slashable.
        let security = SecurityBacking::SignatureSet {
            scheme: ObservedScheme::Secp256k1,
            signers: 1,
            required: 1,
            total_weight,
            slashable: false,
        };
        FinalityAttestation {
            adapter: self.descriptor.id,
            domain: DomainKey::from_parts(&self.descriptor.id, &self.network),
            height: vote.height,
            state_root: vote.state_root,
            finalized_at: vote.epoch,
            time_unit: TimeUnit::Epoch,
            security,
            evidence_digest: evidence.digest(),
            adapter_version: self.descriptor.adapter_version,
            evidence_version: evidence.evidence_version,
            // The Bitcoin checkpoint is what the vote covers on Bitcoin; the
            // state root is the external chain's own commitment.
            attested_block_hash: Some(Hash32::from(vote.checkpoint.block_hash)),
            attested_event_root: None,
            attested_tx_root: None,
        }
    }
}

impl ExternalFinalityAdapter for BabylonEotsAdapter {
    fn descriptor(&self) -> AdapterDescriptor {
        self.descriptor.clone()
    }

    fn has_pinned_trust_anchor(&self) -> bool {
        self.anchor
            .as_ref()
            .is_some_and(|a| a.required_confirmations > 0)
            && !self.epoch_keys.is_empty()
    }

    fn verify(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, AdapterError> {
        let (attestation, conflict) = self.verify_evidence(evidence, policy)?;
        if conflict.is_some() {
            return Err(rule(
                "evidence carries two conflicting epoch votes (equivocation) and cannot attest finality",
            ));
        }
        Ok(attestation)
    }

    fn fault_probes(&self) -> Vec<FaultProbe> {
        let mut probes = vec![
            FaultProbe {
                name: "a state root the votes do not carry is a declaration mismatch".to_string(),
                patch: BytePatch::DeclaredRoot { value: [0u8; 32] },
                expect: ExpectedRefusal::Kind(RefusalKind::DeclarationMismatch),
            },
            FaultProbe {
                name: "a height the votes do not have is a declaration mismatch".to_string(),
                patch: BytePatch::DeclaredHeight { value: u64::MAX },
                expect: ExpectedRefusal::Kind(RefusalKind::DeclarationMismatch),
            },
            FaultProbe {
                name: "a truncated payload must be refused, not partly parsed".to_string(),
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
                name: "the adapter must not attest a different network".to_string(),
                patch: BytePatch::Network {
                    value: "not-the-pinned-network".to_string(),
                },
                expect: ExpectedRefusal::Kind(RefusalKind::WrongAdapter),
            },
        ];

        // A signature-level corruption. The offset is *found* in the encoded
        // payload rather than hard-coded, so the probe follows the encoding
        // instead of an offset a field change would silently move.
        if let Some(golden) = &self.golden {
            if let Some((offset, byte)) = signature_corruption(golden) {
                probes.push(FaultProbe {
                    name: "one corrupted byte of the EOTS signature is a crypto refusal"
                        .to_string(),
                    patch: BytePatch::InPayload {
                        offset,
                        bytes: vec![byte],
                    },
                    expect: ExpectedRefusal::Kind(RefusalKind::Crypto),
                });
            }
        }
        probes
    }

    fn golden_evidence(&self) -> Option<RawConsensusEvidence> {
        self.golden.clone()
    }
}

/// Where to corrupt the golden sample's EOTS signature, and what to write.
///
/// The offset is found by searching the encoded payload for the signature's
/// own first eight bytes rather than hard-coded, and the replacement flips the
/// low bit of the first signature byte, so a BIP340 parse succeeds and the
/// verification is what refuses. Returns `None` when the sample does not
/// decode or carries no signature of the right length.
fn signature_corruption(golden: &RawConsensusEvidence) -> Option<(usize, u8)> {
    let decoded = EotsEvidence::decode(&golden.payload).ok()?;
    let signature = decoded.votes.first()?.signature.as_slice();
    if signature.len() != SCHNORR_SIGNATURE_LEN {
        return None;
    }
    let prefix = signature.get(..8)?;
    let offset = golden
        .payload
        .windows(prefix.len())
        .position(|window| window == prefix)?;
    let first = *signature.first()?;
    Some((offset, first ^ 0x01))
}

fn equivocation_proof(network: &str, first: &EotsVote, second: &EotsVote) -> EotsEquivocationProof {
    let mut proof = EotsEquivocationProof {
        provider: first.provider,
        eots_key: first.eots_key.x_only,
        first_message: epoch_vote_message(network, first),
        second_message: epoch_vote_message(network, second),
        first_signature: first.signature.clone(),
        second_signature: second.signature.clone(),
        first_state_root: first.state_root,
        second_state_root: second.state_root,
        first_checkpoint: first.checkpoint,
        second_checkpoint: second.checkpoint,
        proof_digest: [0u8; 32],
    };
    proof.proof_digest = proof.recomputed_digest();
    proof
}

fn rule(reason: impl Into<String>) -> AdapterError {
    AdapterError::ConsensusRule {
        rule: reason.into(),
    }
}

/// The governance-pinned trust anchor a Babylon EOTS domain is registered
/// under: the chain id, the Bitcoin weak-subjectivity anchor, and the epoch
/// EOTS (and optional post-quantum) key tables the provider announced.
///
/// This is the data a registration carries and a slasher's proof is checked
/// against. It is deliberately a plain, serialisable value: a domain whose
/// adapter cannot be rebuilt from its stored pin is a domain that silently
/// stops serving on restart, so the pin must round-trip through consensus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedBabylonEots {
    /// The chain id every vote in the domain is bound to.
    pub chain_id: u64,
    /// The Bitcoin weak-subjectivity anchor the checkpoints must be buried
    /// under.
    pub anchor: BtcWeakSubjectivityAnchor,
    /// The `(epoch, EOTS key)` table the provider announced.
    pub epoch_keys: Vec<(u64, EotsPublicKey)>,
    /// The `(epoch, post-quantum public key)` table. Its profile is retired,
    /// so [`Self::validate`] refuses a pin whose table is not empty; the field
    /// stays only so a registration that carries one still decodes and is
    /// refused by name.
    #[serde(default)]
    pub epoch_pq_keys: Vec<(u64, Vec<u8>)>,
}

/// Largest epoch-key table a registration may carry. A table is governance
/// data, not a free-form blob; an unbounded one is a vector a hostile
/// registration could use to inflate the domain record.
pub const MAX_PINNED_EPOCHS: usize = 4096;

impl PinnedBabylonEots {
    /// Check the pin's shape. Every field must be well-formed for the pin to
    /// be a trust anchor at all: a pin that does not validate cannot certify a
    /// single vote, and refusing it at install time is the only place the
    /// shape is enforced once.
    ///
    /// # Errors
    ///
    /// A reason naming the field that is wrong.
    pub fn validate(&self) -> Result<(), String> {
        if self.chain_id == 0 {
            return Err("the pinned chain id is zero".to_string());
        }
        if self.anchor.required_confirmations == 0 {
            return Err("the anchor requires zero confirmations".to_string());
        }
        if self.anchor.tip_height < self.anchor.required_confirmations {
            return Err("the anchor tip is shallower than its confirmation depth".to_string());
        }
        if self.anchor.tip_block_hash.iter().all(|b| *b == 0) {
            return Err("the anchor tip block hash is all zero".to_string());
        }
        if self.epoch_keys.is_empty() {
            return Err("the pinned epoch-key table is empty".to_string());
        }
        if self.epoch_keys.len() > MAX_PINNED_EPOCHS {
            return Err(format!(
                "the pinned epoch-key table has {} entries, over the {MAX_PINNED_EPOCHS} cap",
                self.epoch_keys.len()
            ));
        }
        let mut previous: Option<u64> = None;
        for (epoch, key) in &self.epoch_keys {
            if *epoch == 0 {
                return Err("an epoch in the pinned table is zero".to_string());
            }
            if Some(*epoch) <= previous {
                return Err(format!(
                    "the pinned epoch-key table is not strictly increasing at epoch {epoch}"
                ));
            }
            if !key.is_on_curve() {
                return Err(format!(
                    "the EOTS key for epoch {epoch} is not a curve point"
                ));
            }
            previous = Some(*epoch);
        }
        // The post-quantum table named keys in a signature profile that is
        // retired: no vote half under one verifies, so a pin carrying one
        // would let a consumer read a post-quantum posture nothing backs.
        if let Some((epoch, _)) = self.epoch_pq_keys.first() {
            return Err(format!(
                "a post-quantum key is pinned for epoch {epoch}, in the retired signature profile"
            ));
        }
        Ok(())
    }

    /// The EOTS key announced for `epoch`, if the table names it.
    #[must_use]
    pub fn epoch_key(&self, epoch: u64) -> Option<&EotsPublicKey> {
        self.epoch_keys
            .iter()
            .find(|(announced, _)| *announced == epoch)
            .map(|(_, key)| key)
    }

    /// Rebuild the adapter this pin describes, bound to `network`.
    ///
    /// The adapter is reconstructed from the pin on every verification, so a
    /// restart and live operation derive the same trust root from the same
    /// stored data.
    #[must_use]
    pub fn build_adapter(&self, network: &str) -> BabylonEotsAdapter {
        let mut adapter = BabylonEotsAdapter::new(network, self.chain_id).with_anchor(self.anchor);
        for (epoch, key) in &self.epoch_keys {
            adapter = adapter.with_epoch_key(*epoch, *key);
        }
        adapter
    }
}

/// Verify an EOTS equivocation proof against a governance-pinned trust anchor.
///
/// The proof is first checked with nothing but itself ([`EotsEquivocationProof::check`]:
/// both signatures verify under the named key, the messages differ, the
/// digest is the one the fields produce). Then the proof is bound to *this*
/// domain: its votes must have been cast on `network` and name the pinned
/// chain id, and the EOTS key they are signed under must be the one the pin
/// announced for that epoch. Votes a provider cast on two networks, or on
/// another network than this one, are nobody's fault here. A proof that
/// is internally consistent but signed under a key governance never announced
/// is refused - it is a valid equivocation, by somebody who is not this
/// domain's provider.
///
/// # Errors
///
/// The reason the proof does not bind to the pin.
pub fn verify_eots_equivocation(
    network: &str,
    pinned: &PinnedBabylonEots,
    proof: &EotsEquivocationProof,
) -> Result<(), String> {
    proof.check()?;
    let first = parse_epoch_vote_message(&proof.first_message)?;
    if first.network_digest != network_digest(network) {
        return Err(format!(
            "the equivocation votes were not cast on the network {network:?}"
        ));
    }
    if first.chain_id != pinned.chain_id {
        return Err(format!(
            "the equivocation votes name chain id {} but the pinned chain id is {}",
            first.chain_id, pinned.chain_id
        ));
    }
    let Some(announced) = pinned.epoch_key(first.epoch) else {
        return Err(format!(
            "the equivocation votes name epoch {} and no EOTS key was announced for it",
            first.epoch
        ));
    };
    if announced.x_only != proof.eots_key {
        return Err(format!(
            "the equivocation proof is signed under a key the epoch {} announcement does not name",
            first.epoch
        ));
    }
    Ok(())
}

/// Test-only fixtures shared with the intake and transaction-door tests.
///
/// The intake tests need a real signed vote and a real conflicting pair; the
/// private helpers below `mod tests` are not visible outside this module.
/// This surface exists only under `cfg(test)`, and it builds the same bytes a
/// registration and a slasher would build.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::core::address::Address;
    use k256::schnorr::signature::Signer;

    pub(crate) const CHAIN_ID: u64 = 45_261;
    pub(crate) const NETWORK: &str = "babylon-mainnet";
    pub(crate) const EPOCH: u64 = 19_004;
    pub(crate) const HEIGHT: u64 = 884_213;
    /// The seed of the one provider the pinned table names.
    pub(crate) const PINNED_SEED: u8 = 0x5B;

    fn signing_key(seed: u8) -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::from_slice(&[seed; 32]).expect("the seed is a valid scalar")
    }

    pub(crate) fn public_key_for(seed: u8) -> EotsPublicKey {
        let bytes = signing_key(seed).verifying_key().to_bytes();
        let mut x_only = [0u8; SCHNORR_PUBLIC_KEY_LEN];
        x_only.copy_from_slice(bytes.as_slice());
        EotsPublicKey { x_only }
    }

    fn checkpoint(btc_height: u64, salt: u8) -> BtcCheckpoint {
        BtcCheckpoint {
            block_hash: [salt; 32],
            btc_height,
            mmr_root: [salt.wrapping_add(1); 32],
        }
    }

    fn vote(
        seed: u8,
        height: u64,
        epoch: u64,
        state_root: [u8; 32],
        checkpoint: BtcCheckpoint,
    ) -> EotsVote {
        let mut vote = EotsVote {
            provider: [0x11; 32],
            chain_id: CHAIN_ID,
            height,
            epoch,
            state_root,
            checkpoint,
            eots_key: public_key_for(seed),
            signature: Vec::new(),
            post_quantum: None,
        };
        let signature: SchnorrSignature =
            signing_key(seed).sign(&epoch_vote_message(NETWORK, &vote));
        vote.signature = signature.to_bytes().to_vec();
        vote
    }

    fn envelope(votes: Vec<EotsVote>) -> RawConsensusEvidence {
        let payload = EotsEvidence {
            chain_id: CHAIN_ID,
            votes,
        }
        .encode()
        .expect("encodes");
        let decoded = EotsEvidence::decode(&payload).expect("decodes");
        let first = decoded.votes.first().expect("one vote");
        RawConsensusEvidence {
            adapter: eots_adapter_id(),
            evidence_version: EVIDENCE_VERSION,
            network: NETWORK.to_string(),
            payload,
            declared_height: first.height,
            declared_root: first.state_root,
            submitter: Address::from([0x2A; 32]),
        }
    }

    fn first_vote(seed: u8) -> EotsVote {
        vote(seed, HEIGHT, EPOCH, [0x91; 32], checkpoint(870_000, 0x33))
    }

    /// The pin governance installs for `NETWORK`: the one announced key and
    /// a Bitcoin anchor that buries the fixture checkpoints.
    pub(crate) fn pinned() -> PinnedBabylonEots {
        PinnedBabylonEots {
            chain_id: CHAIN_ID,
            anchor: BtcWeakSubjectivityAnchor {
                tip_block_hash: [0xC4; 32],
                tip_height: 870_010,
                required_confirmations: DEFAULT_REQUIRED_BTC_CONFIRMATIONS,
            },
            epoch_keys: vec![(EPOCH, public_key_for(PINNED_SEED))],
            epoch_pq_keys: Vec::new(),
        }
    }

    /// A single well-formed vote by the pinned provider, for registration.
    pub(crate) fn golden_evidence() -> RawConsensusEvidence {
        envelope(vec![first_vote(PINNED_SEED)])
    }

    /// Two conflicting votes by `seed`'s provider at one height and epoch.
    pub(crate) fn conflicting_evidence(seed: u8) -> RawConsensusEvidence {
        let second = vote(seed, HEIGHT, EPOCH, [0x91; 32], checkpoint(869_000, 0x44));
        envelope(vec![first_vote(seed), second])
    }

    /// The equivocation proof a slasher carries, derived exactly as the
    /// adapter derives it from the evidence: verify the pair against `pinned`
    /// and take the proof it yields.
    pub(crate) fn equivocation_proof(
        pinned: &PinnedBabylonEots,
        seed: u8,
    ) -> EotsEquivocationProof {
        let mut policy = VerificationPolicy::strict(0);
        policy.require_slashable = false;
        pinned
            .build_adapter(NETWORK)
            .verify_evidence(&conflicting_evidence(seed), &policy)
            .expect("a conflicting pair verifies and yields a proof")
            .1
            .expect("the pair yields a proof")
    }

    /// An equivocation proof by a provider the pinned table does NOT name.
    ///
    /// The adapter refuses votes signed under a key it never announced, so
    /// this cannot come out of [`Self::equivocation_proof`]; it is built
    /// straight from the two conflicting votes. The proof is internally
    /// consistent - [`EotsEquivocationProof::check`] passes - and is refused
    /// only because the key it names is not the one governance announced.
    pub(crate) fn foreign_equivocation_proof(seed: u8) -> EotsEquivocationProof {
        let first = vote(seed, HEIGHT, EPOCH, [0x91; 32], checkpoint(870_000, 0x33));
        let second = vote(seed, HEIGHT, EPOCH, [0x91; 32], checkpoint(869_000, 0x44));
        super::equivocation_proof(NETWORK, &first, &second)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cross_domain::external::selftest::{admit, ProbeOutcome};

    const CHAIN_ID: u64 = 45_261;
    const NETWORK: &str = "babylon-mainnet";
    const EPOCH: u64 = 19_004;
    const HEIGHT: u64 = 884_213;

    /// A provider key. `0x5B` repeated is a valid secp256k1 scalar.
    fn eots_signing_key() -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::from_slice(&[0x5B; 32]).expect("the seed is a valid scalar")
    }

    /// The x-only public key of a signing key, copied out of the curve type's
    /// own byte array.
    fn x_only_of(signing: &k256::schnorr::SigningKey) -> EotsPublicKey {
        let bytes = signing.verifying_key().to_bytes();
        let mut x_only = [0u8; SCHNORR_PUBLIC_KEY_LEN];
        x_only.copy_from_slice(bytes.as_slice());
        EotsPublicKey { x_only }
    }

    fn eots_public_key() -> EotsPublicKey {
        x_only_of(&eots_signing_key())
    }

    fn checkpoint(btc_height: u64, salt: u8) -> BtcCheckpoint {
        BtcCheckpoint {
            block_hash: [salt; 32],
            btc_height,
            mmr_root: [salt.wrapping_add(1); 32],
        }
    }

    /// A vote signed by the epoch's EOTS key.
    fn signed_vote(
        provider: [u8; 32],
        eots_key: EotsPublicKey,
        height: u64,
        epoch: u64,
        state_root: [u8; 32],
        checkpoint: BtcCheckpoint,
    ) -> EotsVote {
        signed_on(
            NETWORK,
            EotsVote {
                provider,
                chain_id: CHAIN_ID,
                height,
                epoch,
                state_root,
                checkpoint,
                eots_key,
                signature: Vec::new(),
                post_quantum: None,
            },
        )
    }

    /// `vote`, signed for `network` by the epoch's EOTS key.
    fn signed_on(network: &str, mut vote: EotsVote) -> EotsVote {
        use k256::schnorr::signature::Signer;
        let signature: SchnorrSignature =
            eots_signing_key().sign(&epoch_vote_message(network, &vote));
        vote.signature = signature.to_bytes().to_vec();
        vote
    }

    fn golden_vote() -> EotsVote {
        signed_vote(
            [0x11; 32],
            eots_public_key(),
            HEIGHT,
            EPOCH,
            [0x91; 32],
            checkpoint(870_000, 0x33),
        )
    }

    fn envelope(votes: Vec<EotsVote>) -> RawConsensusEvidence {
        let payload = EotsEvidence {
            chain_id: CHAIN_ID,
            votes,
        }
        .encode()
        .expect("encodes");
        let decoded = EotsEvidence::decode(&payload).expect("decodes");
        let first = decoded.votes.first().expect("one vote");
        RawConsensusEvidence {
            adapter: eots_adapter_id(),
            evidence_version: EVIDENCE_VERSION,
            network: NETWORK.to_string(),
            payload,
            declared_height: first.height,
            declared_root: first.state_root,
            submitter: crate::core::address::Address::from([0x2A; 32]),
        }
    }

    fn adapter() -> BabylonEotsAdapter {
        BabylonEotsAdapter::new(NETWORK, CHAIN_ID)
            .with_epoch_key(EPOCH, eots_public_key())
            .with_anchor(BtcWeakSubjectivityAnchor {
                tip_block_hash: [0xC4; 32],
                tip_height: 870_010,
                required_confirmations: DEFAULT_REQUIRED_BTC_CONFIRMATIONS,
            })
    }

    fn policy() -> VerificationPolicy {
        VerificationPolicy::strict(0)
    }

    #[test]
    fn empty_network_adapter_refuses_evidence_fail_closed() {
        // An adapter constructed with an empty network label is a
        // configuration error. It must refuse every evidence payload
        // fail-closed instead of accepting payloads that also carry an
        // empty network (where `"" == ""` would otherwise match).
        let adapter = BabylonEotsAdapter::new("", 0);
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
    fn a_golden_epoch_vote_attests_the_checkpoint_it_signs() {
        let evidence = envelope(vec![golden_vote()]);
        let adapter = adapter().with_golden(evidence.clone());
        let attestation = adapter
            .verify(&evidence, &policy())
            .expect("golden verifies");
        assert_eq!(attestation.height, HEIGHT);
        crate::domain::finality_proof_model::FinalityProofShape::from_external_attestation(
            &adapter.descriptor(),
            &attestation,
        )
        .expect("a verified attestation has a canonical proof shape");
        assert_eq!(attestation.state_root, [0x91; 32]);
        assert_eq!(attestation.finalized_at, EPOCH);
        assert_eq!(
            attestation.attested_block_hash,
            Some(Hash32::from(checkpoint(870_000, 0x33).block_hash))
        );
        assert_eq!(
            attestation.security,
            SecurityBacking::SignatureSet {
                scheme: ObservedScheme::Secp256k1,
                signers: 1,
                required: 1,
                total_weight: u128::from(DEFAULT_REQUIRED_BTC_CONFIRMATIONS),
                // BIP340 alone backs the vote, so the key-extraction slashing
                // is not claimed.
                slashable: false,
            }
        );
        // Admission runs the golden sample first, then every probe, so an
        // adapter that refuses everything cannot pass by refusing.
        let report = admit(&adapter, &policy());
        assert!(report.golden_verified, "{report:?}");
        assert!(report.admitted, "{report:?}");
        assert!(report
            .probes
            .iter()
            .all(|(_, outcome)| matches!(outcome, ProbeOutcome::Refused { .. })));
    }

    #[test]
    fn a_rewritten_state_root_under_an_old_signature_is_refused() {
        let mut vote = golden_vote();
        // Re-point the vote at an attacker's root without re-signing.
        vote.state_root = [0x92; 32];
        let mut evidence = envelope(vec![vote]);
        evidence.declared_root = [0x92; 32];
        let refused = adapter()
            .verify(&evidence, &policy())
            .expect_err("a rewritten root must not verify");
        assert!(
            matches!(refused, AdapterError::Crypto { .. }),
            "{refused:?}"
        );
    }

    #[test]
    fn a_vote_signed_under_a_key_the_epoch_never_announced_is_refused() {
        let stranger = k256::schnorr::SigningKey::from_slice(&[0x77; 32]).expect("valid scalar");
        let stranger_key = x_only_of(&stranger);
        // The vote signs under the stranger's own key, so the signature is
        // internally valid: only the announcement check can refuse it.
        let vote = signed_vote(
            [0x11; 32],
            stranger_key,
            HEIGHT,
            EPOCH,
            [0x91; 32],
            checkpoint(870_000, 0x33),
        );
        let evidence = envelope(vec![vote]);
        let refused = adapter()
            .verify(&evidence, &policy())
            .expect_err("an unannounced key is not a provider");
        assert!(
            matches!(refused, AdapterError::ConsensusRule { .. }),
            "{refused:?}"
        );
    }

    #[test]
    fn a_vote_from_an_epoch_without_an_announced_key_is_refused() {
        let vote = signed_vote(
            [0x11; 32],
            eots_public_key(),
            HEIGHT,
            EPOCH + 1,
            [0x91; 32],
            checkpoint(870_000, 0x33),
        );
        assert!(matches!(
            adapter().verify(&envelope(vec![vote]), &policy()),
            Err(AdapterError::ConsensusRule { .. })
        ));
    }

    #[test]
    fn a_classical_only_vote_is_refused_when_the_caller_requires_post_quantum() {
        let mut vote = golden_vote();
        vote.post_quantum = None;
        let evidence = envelope(vec![vote]);
        let mut pq_policy = policy();
        pq_policy.require_slashable = true;
        assert_eq!(
            adapter().verify(&evidence, &pq_policy),
            Err(AdapterError::UnslashableBacking)
        );
        // Without that requirement a classical half is attestable, and the
        // attestation still says which scheme backed it (with slashable=false).
        let attestation = adapter()
            .verify(&evidence, &policy())
            .expect("a classical vote attests when nobody asked for more");
        assert_eq!(
            attestation.security.observed_scheme(),
            Some(ObservedScheme::Secp256k1)
        );
        assert!(matches!(
            attestation.security,
            SecurityBacking::SignatureSet {
                slashable: false,
                ..
            }
        ));
        // A post-quantum half on the wire does not satisfy that caller
        // either: its profile is retired, so the vote is refused by shape.
        let mut pq_vote = golden_vote();
        pq_vote.post_quantum = Some(PostQuantumHalf {
            public_key: vec![0x42; 2_592],
            signature: vec![0x24; 4_627],
        });
        assert!(matches!(
            adapter().verify(&envelope(vec![pq_vote]), &pq_policy),
            Err(AdapterError::ConsensusRule { .. })
        ));
    }

    #[test]
    fn a_vote_carrying_a_post_quantum_half_is_refused() {
        let mut vote = golden_vote();
        vote.post_quantum = Some(PostQuantumHalf {
            public_key: vec![0x42; 2_592],
            signature: vec![0x24; 4_627],
        });
        let refused = adapter()
            .verify(&envelope(vec![vote]), &policy())
            .expect_err("a post-quantum half in the retired profile is not a second opinion");
        assert!(
            matches!(&refused, AdapterError::ConsensusRule { rule } if rule.contains("retired")),
            "{refused:?}"
        );
    }

    /// The weak-subjectivity inequality: a checkpoint inside the confirmation
    /// window is not buried by the work the anchor states.
    #[test]
    fn a_checkpoint_inside_the_confirmation_window_is_refused() {
        let adapter = adapter();
        // The anchored tip is 870,010 with six required confirmations, so the
        // lowest acceptable checkpoint is 870,004.
        for too_recent in [870_005u64, 870_006, 870_009, 870_010] {
            let vote = signed_vote(
                [0x11; 32],
                eots_public_key(),
                HEIGHT,
                EPOCH,
                [0x91; 32],
                checkpoint(too_recent, 0x33),
            );
            let refused = adapter
                .verify(&envelope(vec![vote]), &policy())
                .expect_err("a shallow checkpoint must be refused");
            assert!(
                matches!(refused, AdapterError::ConsensusRule { .. }),
                "{too_recent}: {refused:?}"
            );
        }
        // Above the anchored tip is not a buried checkpoint at all.
        let ahead = signed_vote(
            [0x11; 32],
            eots_public_key(),
            HEIGHT,
            EPOCH,
            [0x91; 32],
            checkpoint(870_011, 0x33),
        );
        assert!(matches!(
            adapter.verify(&envelope(vec![ahead]), &policy()),
            Err(AdapterError::ConsensusRule { .. })
        ));
        // Exactly at the required depth is buried, and attests.
        let at_depth = signed_vote(
            [0x11; 32],
            eots_public_key(),
            HEIGHT,
            EPOCH,
            [0x91; 32],
            checkpoint(870_004, 0x33),
        );
        assert!(adapter.verify(&envelope(vec![at_depth]), &policy()).is_ok());
    }

    /// Without an anchor the adapter refuses every vote until an anchor is
    /// pinned, matching `BabylonEotsAdapter::new`'s documented starting state.
    #[test]
    fn an_unanchored_domain_reports_no_bitcoin_weight() {
        let adapter =
            BabylonEotsAdapter::new(NETWORK, CHAIN_ID).with_epoch_key(EPOCH, eots_public_key());
        let refused = adapter
            .verify(&envelope(vec![golden_vote()]), &policy())
            .expect_err("an unanchored domain must refuse votes rather than bypass check_buried");
        assert!(matches!(refused, AdapterError::ConsensusRule { .. }));
    }

    #[test]
    fn two_conflicting_epoch_votes_yield_a_proof_anybody_can_check() {
        let first = golden_vote();
        let second = signed_vote(
            [0x11; 32],
            eots_public_key(),
            HEIGHT,
            EPOCH,
            [0x91; 32],
            checkpoint(869_000, 0x44),
        );
        let evidence = envelope(vec![first, second]);
        let (attestation, proof) = adapter()
            .verify_evidence(&evidence, &policy())
            .expect("two conflicting votes still attest in verify_evidence, and yield a proof");
        assert_eq!(attestation.height, HEIGHT);
        // ExternalFinalityAdapter::verify must refuse a self-contradicting 2-vote envelope.
        assert!(matches!(
            adapter().verify(&evidence, &policy()),
            Err(AdapterError::ConsensusRule { .. })
        ));
        let proof = proof.expect("a conflicting pair yields a proof");
        assert!(proof.messages_differ());
        assert_eq!(proof.proof_digest, proof.recomputed_digest());
        assert_eq!(proof.first_checkpoint.btc_height, 870_000);
        assert_eq!(proof.second_checkpoint.btc_height, 869_000);
        // Checkable with nothing but the proof.
        proof.check().expect("the proof holds");
        // Cross-height honest votes or spoofed state roots must be rejected by check().
        let honest_other_height = signed_vote(
            [0x11; 32],
            eots_public_key(),
            HEIGHT + 1,
            EPOCH,
            [0x92; 32],
            checkpoint(870_000, 0x44),
        );
        let mut cross_height = proof.clone();
        cross_height.second_message = epoch_vote_message(NETWORK, &honest_other_height);
        cross_height.second_signature = honest_other_height.signature;
        cross_height.second_state_root = honest_other_height.state_root;
        cross_height.second_checkpoint = honest_other_height.checkpoint;
        cross_height.proof_digest = cross_height.recomputed_digest();
        assert!(
            cross_height.check().is_err(),
            "two honest votes from different heights must not verify as equivocation"
        );
        let mut spoofed_root = proof.clone();
        spoofed_root.first_state_root = [0xEE; 32];
        spoofed_root.proof_digest = spoofed_root.recomputed_digest();
        assert!(
            spoofed_root.check().is_err(),
            "spoofed state_root not bound to signed message must be rejected"
        );
        // And a tampered pair no longer holds together.
        let mut tampered = proof;
        tampered.second_message[EPOCH_VOTE_TAG.len()] ^= 0xFF;
        assert!(
            tampered.check().is_err(),
            "the proof is bound to the signed bytes"
        );
    }

    #[test]
    fn a_repeated_identical_vote_is_not_equivocation() {
        let vote = golden_vote();
        let decoded = EotsEvidence {
            chain_id: CHAIN_ID,
            votes: vec![vote.clone(), vote],
        };
        assert!(decoded.conflict().is_none());
    }

    #[test]
    fn votes_by_two_different_providers_are_not_one_equivocation() {
        let first = golden_vote();
        let second = signed_vote(
            [0x22; 32],
            eots_public_key(),
            HEIGHT,
            EPOCH,
            [0x92; 32],
            checkpoint(870_000, 0x33),
        );
        let decoded = EotsEvidence {
            chain_id: CHAIN_ID,
            votes: vec![first, second],
        };
        // Two providers disagreeing is a fork with two authors, not one
        // provider signing twice, and this adapter does not attest it.
        assert!(matches!(
            decoded.validate_shape(),
            Err(AdapterError::ConsensusRule { .. })
        ));
        assert!(decoded.conflict().is_none());
    }

    #[test]
    fn a_vote_for_another_chain_id_is_refused() {
        let mut vote = golden_vote();
        vote.chain_id = CHAIN_ID + 1;
        assert!(matches!(
            adapter().verify(&envelope(vec![vote]), &policy()),
            Err(AdapterError::ConsensusRule { .. })
        ));
    }

    #[test]
    fn a_signature_over_a_different_epoch_is_refused() {
        let vote = golden_vote();
        // Keep the signature, change the epoch the vote claims. The epoch is
        // inside the signed message, so this is a forgery and not a replay.
        let mut moved = vote;
        moved.epoch = EPOCH + 1;
        let evidence = envelope(vec![moved]);
        let refused = BabylonEotsAdapter::new(NETWORK, CHAIN_ID)
            .with_epoch_key(EPOCH, eots_public_key())
            .with_epoch_key(EPOCH + 1, eots_public_key())
            .with_anchor(BtcWeakSubjectivityAnchor {
                tip_block_hash: [0xC4; 32],
                tip_height: 870_010,
                required_confirmations: DEFAULT_REQUIRED_BTC_CONFIRMATIONS,
            })
            .verify(&evidence, &policy())
            .expect_err("the epoch is inside the signed message");
        assert!(
            matches!(refused, AdapterError::Crypto { .. }),
            "{refused:?}"
        );
    }

    #[test]
    fn an_eots_key_outside_the_curve_is_refused_before_any_signature_check() {
        let not_a_point = EotsPublicKey { x_only: [0xFF; 32] };
        assert!(!not_a_point.is_on_curve());
        let vote = EotsVote {
            provider: [0x11; 32],
            chain_id: CHAIN_ID,
            height: HEIGHT,
            epoch: EPOCH,
            state_root: [0x91; 32],
            checkpoint: checkpoint(870_000, 0x33),
            eots_key: not_a_point,
            signature: vec![0x11; SCHNORR_SIGNATURE_LEN],
            post_quantum: None,
        };
        assert!(matches!(
            EotsEvidence {
                chain_id: CHAIN_ID,
                votes: vec![vote]
            }
            .validate_shape(),
            Err(AdapterError::ConsensusRule { .. })
        ));
    }

    #[test]
    fn an_all_zero_signature_is_refused_by_shape_not_by_the_curve() {
        let mut vote = golden_vote();
        vote.signature = vec![0u8; SCHNORR_SIGNATURE_LEN];
        assert!(matches!(
            EotsEvidence {
                chain_id: CHAIN_ID,
                votes: vec![vote]
            }
            .validate_shape(),
            Err(AdapterError::ConsensusRule { .. })
        ));
    }

    #[test]
    fn a_third_vote_is_refused_by_the_cap() {
        let vote = golden_vote();
        let decoded = EotsEvidence {
            chain_id: CHAIN_ID,
            votes: vec![vote.clone(), vote.clone(), vote],
        };
        assert!(matches!(
            decoded.validate_shape(),
            Err(AdapterError::ConsensusRule { .. })
        ));
    }

    #[test]
    fn a_payload_with_trailing_bytes_is_malformed() {
        let payload = EotsEvidence {
            chain_id: CHAIN_ID,
            votes: vec![golden_vote()],
        }
        .encode()
        .expect("encodes");
        let mut extended = payload;
        extended.push(0x00);
        assert!(matches!(
            EotsEvidence::decode(&extended),
            Err(AdapterError::Malformed { .. })
        ));
    }

    #[test]
    fn a_declared_height_the_payload_does_not_have_is_a_mismatch() {
        let mut evidence = envelope(vec![golden_vote()]);
        evidence.declared_height = HEIGHT + 1;
        assert_eq!(
            adapter().verify(&evidence, &policy()),
            Err(AdapterError::DeclarationMismatch { field: "height" })
        );
    }

    #[test]
    fn an_age_beyond_the_callers_window_is_stale_and_a_future_epoch_is_stale() {
        let evidence = envelope(vec![golden_vote()]);
        let mut old = policy();
        old.now = EPOCH + 100;
        old.max_age = 10;
        assert!(matches!(
            adapter().verify(&evidence, &old),
            Err(AdapterError::Stale { .. })
        ));
        let mut future = policy();
        future.now = EPOCH - 100;
        future.max_age = 10;
        assert!(matches!(
            adapter().verify(&evidence, &future),
            Err(AdapterError::Stale { .. })
        ));
        let mut current = policy();
        current.now = EPOCH + 5;
        current.max_age = 10;
        assert!(adapter().verify(&evidence, &current).is_ok());
    }

    #[test]
    fn a_depth_requirement_the_adapter_cannot_meet_is_refused() {
        let evidence = envelope(vec![golden_vote()]);
        let mut deeper = policy();
        deeper.min_depth = 5;
        assert_eq!(
            adapter().verify(&evidence, &deeper),
            Err(AdapterError::InsufficientDepth {
                observed: 1,
                required: 5
            })
        );
    }

    /// The carrier of a vote does not choose whose vote it is: the provider is
    /// under the signature, in an attestation and in a fault proof alike.
    #[test]
    fn a_vote_relabelled_to_another_provider_is_refused() {
        let mut vote = golden_vote();
        vote.provider = [0x12; 32];
        assert!(matches!(
            adapter().verify(&envelope(vec![vote]), &policy()),
            Err(AdapterError::Crypto { .. })
        ));

        let second = EotsVote {
            checkpoint: checkpoint(869_000, 0x44),
            ..golden_vote()
        };
        let second = signed_on(NETWORK, second);
        let mut proof = equivocation_proof(NETWORK, &golden_vote(), &second);
        proof.check().expect("an honest report holds");
        proof.provider = [0x12; 32];
        proof.proof_digest = proof.recomputed_digest();
        let refused = proof.check().expect_err("blames somebody else");
        assert!(refused.contains("finality provider"), "{refused}");
    }

    /// One provider that votes on two networks has voted twice, once on each.
    #[test]
    fn votes_on_two_networks_are_neither_replayed_nor_an_equivocation() {
        let pinned = test_support::pinned();
        let elsewhere = signed_on(
            "babylon-testnet",
            EotsVote {
                state_root: [0x92; 32],
                ..golden_vote()
            },
        );
        assert!(matches!(
            adapter().verify(&envelope(vec![elsewhere.clone()]), &policy()),
            Err(AdapterError::Crypto { .. })
        ));

        let mut mixed = equivocation_proof(NETWORK, &golden_vote(), &elsewhere);
        mixed.second_message = epoch_vote_message("babylon-testnet", &elsewhere);
        mixed.proof_digest = mixed.recomputed_digest();
        let refused = mixed.check().expect_err("two networks, two votes");
        assert!(refused.contains("different external networks"), "{refused}");

        let here = signed_on("babylon-testnet", golden_vote());
        let real_fault = equivocation_proof("babylon-testnet", &here, &elsewhere);
        verify_eots_equivocation("babylon-testnet", &pinned, &real_fault)
            .expect("a fault on the network it happened on");
        let refused = verify_eots_equivocation(NETWORK, &pinned, &real_fault)
            .expect_err("a fault of another network");
        assert!(refused.contains("not cast on the network"), "{refused}");
    }

    /// The family's row of the shared adapter card.
    pub(crate) fn card() -> crate::tests::external_adapter_cards::Card {
        let golden = test_support::golden_evidence();
        let pinned = test_support::pinned();
        let policy = policy();
        crate::tests::external_adapter_cards::Card {
            spec: crate::cross_domain::external::intake::AdapterSpec::BabylonEots {
                network: golden.network.clone(),
                pinned: Some(pinned),
            },
            policy,
            golden,
        }
    }
}
