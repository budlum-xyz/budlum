//! Signing-lane votes (F1, F2): the BPQS-2 vote, its 32-byte commitment and
//! its opening.
//!
//! A vote's hash-based signature never enters the ledger. The gossiped vote
//! carries a BLS vote and the 32-byte commitment; the BPQS-2 signature (the
//! opening) travels on the witness channel. A vote whose opening is missing
//! or invalid is not counted (S4).
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (docs/pq/LDF_DESIGN.md section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};

use super::hash::{len32, shake_tagged};
use super::LdfError;
use crate::crypto::ctx;
use budlum_bpqs::leaf_map;
use budlum_bpqs::{Profile, PublicKey as BpqsPublicKey};

/// Domain tag of the vote commitment (the same tag family as the proposal
/// commitment).
pub const TAG_VOTE_COMMIT: &[u8] = b"BDLM_LDF_COMMIT_V1";

/// The phase of a vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VotePhase {
    /// Prevote (F1).
    Prevote,
    /// Precommit (F2).
    Precommit,
}

impl crate::core::map_keys::MapKey for (u32, VotePhase) {
    fn to_key_string(&self) -> String {
        format!("{}:{}", self.0, self.1.byte())
    }
    fn from_key_string(s: &str) -> Result<Self, String> {
        let [voter, phase] = crate::core::map_keys::parts::<2>(s)?;
        let phase = match phase {
            "1" => VotePhase::Prevote,
            "2" => VotePhase::Precommit,
            _ => return Err(format!("invalid vote phase in map key `{s}`")),
        };
        Ok((crate::core::map_keys::parse_uint(voter, "voter")?, phase))
    }
}

impl VotePhase {
    pub(crate) const fn byte(self) -> u8 {
        match self {
            Self::Prevote => 1,
            Self::Precommit => 2,
        }
    }
}

/// The precommit message (F2): what a signing-lane validator signs once it
/// has seen two thirds of the prevotes with their openings verified locally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteMessage {
    /// Chain id.
    pub chain_id: u64,
    /// Epoch.
    pub epoch: u64,
    /// Phase.
    pub phase: VotePhase,
    /// Checkpoint height.
    pub checkpoint_height: u64,
    /// SHAKE-256 of the checkpoint header's full bytes.
    pub checkpoint_header_shake: [u8; 32],
    /// Checkpoint block hash.
    pub checkpoint_hash: [u8; 32],
    /// The ladder end value of the lock covering the checkpoint (mutual
    /// lock, S2): the signing lane signs the work lane's state.
    pub lock_tip: [u8; 32],
    /// Digest of the signing-lane validator set.
    pub validator_set_hash: [u8; 32],
    /// At an epoch-end checkpoint, the next epoch's lane set roots
    /// (signing, work); otherwise `None`.
    pub next_lane_set_roots: Option<([u8; 32], [u8; 32])>,
    /// The consensus kinds this validator verified at this checkpoint, one
    /// bit per kind (capability register).
    pub verified_kinds: u64,
}

impl VoteMessage {
    /// The 32-byte digest the BPQS-2 vote leaf signs.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let (has_next, next_a, next_b) = match self.next_lane_set_roots {
            Some((a, b)) => (1u8, a, b),
            None => (0u8, [0u8; 32], [0u8; 32]),
        };
        shake_tagged(
            ctx::LDF_VOTE_V1,
            &[
                &self.chain_id.to_be_bytes(),
                &self.epoch.to_be_bytes(),
                &[self.phase.byte()],
                &self.checkpoint_height.to_be_bytes(),
                &self.checkpoint_header_shake,
                &self.checkpoint_hash,
                &self.lock_tip,
                &self.validator_set_hash,
                &[has_next],
                &next_a,
                &next_b,
                &self.verified_kinds.to_be_bytes(),
            ],
        )
    }
}

/// A signing-lane validator's registered BPQS-2 key, as the verifier needs
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoterKey {
    /// The profile (tree height).
    pub profile: Profile,
    /// The public key.
    pub pk: BpqsPublicKey,
    /// The key's era.
    pub era: u32,
    /// The era's first height.
    pub era_start: u64,
}

impl VoterKey {
    /// The leaf the leaf map assigns to a vote of `phase` at `checkpoint`.
    ///
    /// # Errors
    ///
    /// [`LdfError::Bpqs`] when the checkpoint is outside the key's era.
    pub fn vote_leaf(&self, phase: VotePhase, checkpoint: u64) -> Result<u32, LdfError> {
        match phase {
            VotePhase::Prevote => {
                leaf_map::validator_prevote(self.profile, checkpoint, self.era_start)
            }
            VotePhase::Precommit => {
                leaf_map::validator_precommit(self.profile, checkpoint, self.era_start)
            }
        }
        .map_err(LdfError::Bpqs)
    }
}

/// The vote commitment: SHAKE-256 of the tag, `PK.root`, era, leaf, the
/// vote digest and the signature.
#[must_use]
pub fn vote_commitment(
    pk_root: &[u8; 32],
    era: u32,
    leaf: u32,
    digest: &[u8; 32],
    signature: &[u8],
) -> [u8; 32] {
    shake_tagged(
        TAG_VOTE_COMMIT,
        &[
            pk_root,
            &era.to_be_bytes(),
            &leaf.to_be_bytes(),
            digest,
            &len32(signature),
            signature,
        ],
    )
}

/// A gossiped vote: the post-quantum part is only the commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningVote {
    /// The message.
    pub message: VoteMessage,
    /// The voter's index in the signing-lane set.
    pub voter: u32,
    /// The 32-byte commitment to the BPQS-2 signature.
    pub vote_commit: [u8; 32],
    /// The BLS vote, when BLS is enabled.
    pub bls_signature: Option<Vec<u8>>,
}

/// A vote opening on the witness channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteOpening {
    /// Epoch.
    pub epoch: u64,
    /// Checkpoint height.
    pub checkpoint_height: u64,
    /// The voter's index.
    pub voter: u32,
    /// The phase.
    pub phase: VotePhase,
    /// The BPQS-2 signature bytes.
    pub signature: Vec<u8>,
}

impl VoteOpening {
    /// Verify the opening against the voter's key and the vote's
    /// commitment: the leaf must be the one the leaf map assigns, the
    /// signature must verify over the message digest, and the commitment
    /// must be the commitment of exactly this signature.
    ///
    /// # Errors
    ///
    /// [`LdfError`] naming the failed check.
    pub fn verify(
        &self,
        key: &VoterKey,
        message: &VoteMessage,
        vote_commit: &[u8; 32],
    ) -> Result<(), LdfError> {
        if self.epoch != message.epoch
            || self.checkpoint_height != message.checkpoint_height
            || self.phase != message.phase
        {
            return Err(LdfError::Vote("opening is for another vote"));
        }
        let leaf = key.vote_leaf(self.phase, self.checkpoint_height)?;
        let digest = message.digest();
        budlum_bpqs::verify_bytes(
            key.profile,
            &key.pk,
            key.era,
            leaf,
            ctx::LDF_VOTE_V1,
            &digest,
            &self.signature,
        )
        .map_err(LdfError::Bpqs)?;
        if vote_commitment(&key.pk.pk_root, key.era, leaf, &digest, &self.signature) != *vote_commit
        {
            return Err(LdfError::Vote("commitment does not match the opening"));
        }
        Ok(())
    }
}

/// Two valid openings by one voter under one vote leaf over different
/// messages: double prevote or double precommit (S5, slashable).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoubleVoteEvidence {
    /// The first message.
    pub message_a: VoteMessage,
    /// Its opening.
    pub opening_a: VoteOpening,
    /// The second message.
    pub message_b: VoteMessage,
    /// Its opening.
    pub opening_b: VoteOpening,
}

impl DoubleVoteEvidence {
    /// Check the evidence against the voter's key.
    ///
    /// # Errors
    ///
    /// [`LdfError::NotEvidence`] when the two votes do not share a leaf or
    /// carry the same message, and the BPQS-2 errors of either opening.
    pub fn check(&self, key: &VoterKey) -> Result<u32, LdfError> {
        let (a, b) = (&self.opening_a, &self.opening_b);
        if a.voter != b.voter || a.phase != b.phase || a.checkpoint_height != b.checkpoint_height {
            return Err(LdfError::NotEvidence("the openings use different leaves"));
        }
        let (da, db) = (self.message_a.digest(), self.message_b.digest());
        if da == db {
            return Err(LdfError::NotEvidence("the two votes sign one message"));
        }
        let leaf = key.vote_leaf(a.phase, a.checkpoint_height)?;
        for (opening, digest) in [(a, da), (b, db)] {
            budlum_bpqs::verify_bytes(
                key.profile,
                &key.pk,
                key.era,
                leaf,
                ctx::LDF_VOTE_V1,
                &digest,
                &opening.signature,
            )
            .map_err(LdfError::Bpqs)?;
        }
        Ok(a.voter)
    }
}

/// Two valid proposal signatures by one proposer under one proposal leaf
/// over different proposal digests (double proposal, slashable).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoubleProposalEvidence {
    /// Height.
    pub height: u64,
    /// Attempt (0 or 1).
    pub attempt: u8,
    /// The first proposal digest `m`.
    pub digest_a: [u8; 32],
    /// Its signature.
    pub signature_a: Vec<u8>,
    /// The second proposal digest.
    pub digest_b: [u8; 32],
    /// Its signature.
    pub signature_b: Vec<u8>,
}

impl DoubleProposalEvidence {
    /// Check the evidence against the proposer's key.
    ///
    /// # Errors
    ///
    /// [`LdfError::NotEvidence`] for equal digests and the BPQS-2 errors of
    /// either signature.
    pub fn check(&self, key: &VoterKey) -> Result<(), LdfError> {
        if self.digest_a == self.digest_b {
            return Err(LdfError::NotEvidence("the two proposals sign one digest"));
        }
        let leaf =
            leaf_map::validator_proposal(key.profile, self.height, key.era_start, self.attempt)
                .map_err(LdfError::Bpqs)?;
        for (digest, sig) in [
            (&self.digest_a, &self.signature_a),
            (&self.digest_b, &self.signature_b),
        ] {
            budlum_bpqs::verify_bytes(
                key.profile,
                &key.pk,
                key.era,
                leaf,
                ctx::LDF_PROPOSAL_V1,
                digest,
                sig,
            )
            .map_err(LdfError::Bpqs)?;
        }
        Ok(())
    }
}
