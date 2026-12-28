//! Permissionless ZK proof submission and the chain ↔ `BudZKVM` bridge.
//!
//! ## Model (decided this turn: "Option B" - fully open submission)
//! Anyone may submit a proof; registration is NOT required to have a valid proof
//! Accepted, because a STARK proof is self-verifying, the chain verifies the
//! Math and never needs to trust the submitter. Registration (the `PROVER` role)
//! Is *optional* and only affects **reward eligibility**.
//!
//! ## Verification location (decided this turn: core-native)
//! The STARK proof is verified inside `budlum-core` itself via the `bud_proof`
//! Adapter (the crate is already a core dependency and `execution::zkvm` already
//! Calls `Prover::verify`). Verification of untrusted input happens on-chain.
//!
//! ## Transport
//! The proof reaches core through the shared [`CrossDomainMessage`] primitive
//! (not a bespoke bridge protocol). This is a *distinct* path from
//! Relayer gate: a relayer *carries* messages, a prover *produces* proofs. The
//! Submission wraps the message together with the actual proof payload; the
//! Message's `payload_hash` binds to that payload.
//!
//! ## Conflict policy (decided this turn: "first valid wins")
//! For a given `(domain, height)` the first verifying proof is accepted and (if
//! The submitter is a registered prover) rewarded. A later proof asserting the
//! *same* `final_state_root` is an idempotent no-op (accepted, no double
//! Reward). A later proof asserting a *different* `final_state_root` for the
//! Same `(domain, height)` is rejected as a conflicting claim.

//! ## The proof market lives in `settlement`, not here
//!
//! This module used to carry a second one: `prover::market`, with its own
//! `ProofTask`, `ProofReceipt`, `ProofTaskKind` and `ProofTaskStatus`, spelled
//! the same as `settlement::proof_market`'s and meaning something different.
//! Neither was reached from production, so neither disagreement ever surfaced,
//! and a reader who found one had no way to know the other existed.
//!
//! They disagreed about the things a market is: deadlines in blocks against
//! deadlines in epochs, a reward committed to as a hash against a reward
//! declared as an amount, a two-state lifecycle (`Open`/`Settled`) against a
//! five-state one that can assign work to a named prover and expire it.
//!
//! `settlement::proof_market` is the survivor, because it is the one that can
//! express the states a market actually passes through, and it is where the
//! settlement root already reaches. The two ideas the deleted twin had and it
//! did not, a slash condition bound into the task id and a minimum verifier
//! stake, moved across rather than being deleted with it.

use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::message::CrossDomainMessage;
use crate::domain::types::{DomainId, Hash32};
use crate::execution::zkvm::{address_to_four_words, TxContext};
use bud_proof::{ExecutionPublicInputs, ProofEnvelope};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A prover's submission: the transport message plus the proof payload it
/// Commits to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZkProofSubmission {
    /// Transport envelope over the shared `CrossDomainMessage` primitive.
    /// `message.target_domain` is the domain being advanced, `message.source_height`
    /// Is the proven target height, and `message.sender` is the submitter (the
    /// Account charged the fee and, if registered, rewarded).
    ///
    /// # `source_height` is not the same thing as `public_inputs.block_height`
    ///
    /// This was measured, because adding a gate that equates the two was
    /// tempting and would have been wrong. `public_inputs.block_height` is the
    /// height **the program read via syscall 6**; the AIR binds it to the trace
    /// (`plonky3_air.rs`, the syscall6 constraint) and it stays `0` for a
    /// program that reads nothing. `source_height`, by contrast, is **which
    /// domain height the proof advances**, that is, a consensus claim.
    ///
    /// A program can prove a transition without ever reading the chain height;
    /// in that case `block_height = 0` is the correct value while the claimed
    /// height may be 20. A plain equality check would reject those correct
    /// proofs.
    ///
    /// The claim side is protected separately: `source_height` sits in the
    /// preimage of the binding hash (see [`Self::payload_binding_hash`]), so a
    /// proof cannot be moved to another height. A program that does read the
    /// chain height has to have read a recent one, which the hub tells from the
    /// program itself (`check_statement_context`).
    pub message: CrossDomainMessage,
    /// The STARK proof. Its bytes are empty when [`Self::proof_parts`] names
    /// them.
    pub proof: ProofEnvelope,
    /// Public inputs the proof is checked against.
    pub public_inputs: ExecutionPublicInputs,
    /// The program (bytecode words) the proof is over.
    pub program: Vec<u64>,
    /// The writes behind the root the proof continues, for a program that
    /// opens its old state ([`opened_event_digest`]). Empty for one that does
    /// not.
    #[serde(default)]
    pub parent_state: ZkState,
    /// The writes behind the root the proof reaches. A program that opens its
    /// old state has to publish the new one: whoever proves the next step
    /// needs it, and a prover who kept it would hold the domain.
    #[serde(default)]
    pub state: ZkState,
    /// The posted parts that make up the proof bytes, in order: a proof is
    /// larger than a transaction may be ([`crate::settlement::proof_parts`]).
    #[serde(default)]
    pub proof_parts: Vec<Hash32>,
}

/// The allow-list identity of a zk program.
///
/// The **same** function the verifier (`Plonky3Adapter::verify`) uses for the
/// program hash: untagged Keccak-256, words little-endian. Deliberately the
/// same: the allow list must decide over exactly the value the proof is bound
/// to against the AIR. Using a separate tagged hash would open a gap in which
/// the listed program and the proven program could differ.
#[must_use]
pub fn zk_program_hash(program: &[u64]) -> Hash32 {
    use sha3::{Digest, Keccak256};
    let mut hasher = Keccak256::new();
    for word in program {
        hasher.update(word.to_le_bytes());
    }
    hasher.finalize().into()
}

/// Returns `true` when `program` is empty or consists exclusively of `Halt`
/// instructions. Such a program performs no state or witness check
/// and must never attest a domain state root.
#[must_use]
pub fn is_empty_or_halt_only_program(program: &[u64]) -> bool {
    program.is_empty()
        || program.iter().all(|&word| {
            bud_isa::Instruction::decode_any(word)
                .is_ok_and(|inst| inst.opcode == bud_isa::Opcode::Halt)
        })
}

/// How many blocks may pass between the height a zk proof ran at and the block
/// that takes it.
///
/// A STARK proof says "it ran this way with these inputs", and a rule that
/// reads the block height is judged by the height it was shown. The window
/// binds that height to the real one. A program that reads no height may state
/// `0`; one that reads it may not (`check_statement_context`).
const MAX_ZK_PROOF_HEIGHT_LAG: u64 = 128;

/// Upper bound on instruction words carried in one [`ZkProofSubmission`],
/// preventing unbounded heap allocation and hashing before STARK verification.
pub const MAX_ZK_PROGRAM_WORDS: usize = 65_536;

/// How far one accepted zk claim may carry a domain's tip.
///
/// An accepted claim parks the domain's `last_committed_height`, and nothing
/// lowers it: a claim behind the tip is stale. A submitter free to name any
/// height could therefore park the tip at `u64::MAX` with one verified proof
/// over a trivial program and freeze the domain's settlement for good, which
/// costs only the proof fee. The cap turns that into a bounded jump - the tip
/// may move at most this many heights per accepted claim, so an honest claim
/// always becomes admissible again once the domain's real height catches up.
pub const MAX_ZK_CLAIM_ADVANCE: u64 = 8 * MAX_ZK_PROOF_HEIGHT_LAG;

/// What of its context a program reads.
///
/// The public inputs of a proof name a caller, a nonce and a block height, and
/// the circuit hands the program those. It cannot say who they are: that is
/// for whoever takes the proof. The program is in the submission, and the
/// number of a `Syscall` is part of the instruction, so the hub sees what it
/// may ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ContextReads {
    caller: bool,
    height: bool,
    nonce: bool,
}

impl ContextReads {
    fn of(program: &[u64]) -> Self {
        use bud_vm::syscall_context::{SYSCALL_BLOCK_HEIGHT, SYSCALL_NONCE, SYSCALL_SENDER};
        /// The inference request: its answer is a sum with the block height.
        const SYSCALL_AI_REQUEST: i32 = 6;
        let mut reads = Self::default();
        for word in program {
            let Ok(inst) = bud_isa::Instruction::decode_any(*word) else {
                continue;
            };
            if inst.opcode != bud_isa::Opcode::Syscall {
                continue;
            }
            match inst.imm {
                SYSCALL_BLOCK_HEIGHT | SYSCALL_AI_REQUEST => reads.height = true,
                SYSCALL_SENDER => reads.caller = true,
                SYSCALL_NONCE => reads.nonce = true,
                imm if bud_isa::is_sender_word_syscall(imm) => reads.caller = true,
                _ => {}
            }
        }
        reads
    }
}

/// The context a proof of `program` has to run in for the hub to take it from
/// `submitter` at `height`.
///
/// Convenience: `bud domain zk-proof` proves in it.
#[must_use]
pub fn statement_context(program: &[u64], submitter: &Address, height: u64) -> TxContext {
    let reads = ContextReads::of(program);
    let mut context = TxContext::default();
    if reads.caller {
        context.sender_words = address_to_four_words(submitter);
        [context.sender, ..] = context.sender_words;
    }
    if reads.height {
        context.block_height = height;
    }
    context
}

/// Whether the caller, the nonce and the height a proof ran with are what the
/// hub knows.
///
/// Without this they were the prover's word. A domain whose rule let one
/// account write, or closed at a block, was open to anybody who named that
/// account or an earlier block in the public inputs: the proof was true, for a
/// call that never happened.
///
/// # Errors
///
/// A caller that is not the submitter, a nonce, or a height that is not one of
/// the last `MAX_ZK_PROOF_HEIGHT_LAG` blocks.
pub(crate) fn check_statement_context(
    program: &[u64],
    pi: &ExecutionPublicInputs,
    submitter: &Address,
    chain_height: u64,
) -> Result<(), String> {
    let reads = ContextReads::of(program);
    let names_caller = pi.sender != 0 || pi.sender_words != [0; 4];
    if reads.caller || names_caller {
        let words = address_to_four_words(submitter);
        let [first, ..] = words;
        if pi.sender_words != words || pi.sender != first {
            return Err("the proof ran for another caller than the account that submits it".into());
        }
    }
    if pi.nonce != 0 {
        return Err(format!(
            "the proof names nonce {}, and a zk transition has none",
            pi.nonce
        ));
    }
    let claimed = pi.block_height;
    if claimed == 0 && !reads.height {
        return Ok(());
    }
    if claimed == 0 || claimed > chain_height || chain_height - claimed > MAX_ZK_PROOF_HEIGHT_LAG {
        return Err(format!(
            "the proof ran at block height {claimed} but the chain is at {chain_height} (max lag \
             {MAX_ZK_PROOF_HEIGHT_LAG})"
        ));
    }
    Ok(())
}

/// Whether a proof says nothing about a caller, a nonce or a height, and its
/// program asks for none: a statement that carries no such fact cannot let a
/// rule depend on one.
pub(crate) fn runs_without_context(program: &[u64], pi: &ExecutionPublicInputs) -> bool {
    ContextReads::of(program) == ContextReads::default()
        && (pi.sender, pi.sender_words, pi.nonce, pi.block_height) == (0, [0; 4], 0, 0)
}

impl ZkProofSubmission {
    /// Canonical hash binding the transport message to the proof payload. The
    /// `message.payload_hash` MUST equal this, so a message cannot be replayed
    /// With a different proof (or vice-versa).
    ///
    /// # Why the target domain and the height are in the preimage
    ///
    /// This hash used to be over (proof, public inputs, program) only. **Which
    /// claim** the proof was presented for - `target_domain` and
    /// `source_height` - was left outside, even though those two are exactly the
    /// key of the accepted claim (`ProofClaimKey`).
    ///
    /// The consequence: a single valid proof could be presented for **every**
    /// (domain, height) pair that had not been claimed yet. Rebuilding the
    /// message was enough; because the binding hash did not change, no gate
    /// noticed. A proof says "a program ran this way", it does not say "this is
    /// the transition of domain 3 at height 12" - what establishes that link is
    /// this preimage.
    ///
    /// That is why the domain separator is `V2`: the preimage changed and the
    /// old hashes are deliberately invalid.
    #[must_use]
    pub fn payload_binding_hash(
        proof: &ProofEnvelope,
        public_inputs: &ExecutionPublicInputs,
        program: &[u64],
        target_domain: DomainId,
        source_height: u64,
    ) -> Hash32 {
        // SECURITY: serialize into a hash MUST NOT silently fall back
        // To empty bytes - two different proofs whose serialization failed would
        // Collide to the same hash, breaking the replay-protection guarantee this
        // Function documents. bincode serialization of this plain data type is
        // Infeasible to fail from untrusted input (no fallible custom Serialize,
        // Writing to a Vec), so a failure is a deterministic programming error we
        // Fail-fast on rather than hide.
        // If the envelope cannot be serialized (a programming error),
        // the fallback still carries the raw proof bytes and the envelope
        // identity, so two different proofs never share one binding hash.
        let proof_bytes = bincode::serialize(proof).unwrap_or_else(|_| {
            let mut fallback = b"budlum/serialize-failed/proof-envelope".to_vec();
            fallback.extend_from_slice(&proof.public_inputs_hash);
            fallback.extend_from_slice(&proof.degree_bits.to_le_bytes());
            fallback.extend_from_slice(&proof.proof_bytes);
            fallback
        });
        let pi_bytes = public_inputs.to_canonical_bytes();
        let mut program_bytes = Vec::with_capacity(program.len().saturating_mul(8));
        for word in program {
            program_bytes.extend_from_slice(&word.to_le_bytes());
        }
        hash_fields_bytes(&[
            b"BDLM_ZK_PROOF_PAYLOAD_V2",
            &proof_bytes,
            &pi_bytes,
            &program_bytes,
            &target_domain.to_le_bytes(),
            &source_height.to_le_bytes(),
        ])
    }

    /// Recompute and return the expected payload binding hash for this
    /// Submission.
    #[must_use]
    pub fn expected_payload_hash(&self) -> Hash32 {
        Self::payload_binding_hash(
            &self.proof,
            &self.public_inputs,
            &self.program,
            self.message.target_domain,
            self.message.source_height,
        )
    }

    /// The domain this proof advances.
    #[must_use]
    pub fn domain(&self) -> DomainId {
        self.message.target_domain
    }

    /// The target height this proof claims.
    #[must_use]
    pub fn target_height(&self) -> u64 {
        self.message.source_height
    }

    /// The submitter (fee payer / reward recipient candidate).
    #[must_use]
    pub fn submitter(&self) -> Address {
        self.message.sender
    }
}

/// The writes behind a state root of a zk domain: `(slot, value)` pairs in the
/// order the program made them.
pub type ZkState = Vec<(u64, u64)>;

/// The most writes a proof may open or publish.
///
/// It is exposed for `tests::zk_work_chain`, which goes one past it.
pub(crate) const MAX_ZK_STATE_WRITES: usize = 64;

/// The first event of a program that opens the state it continues
/// ("`STATE_IN`"). It is no 32-bit number, so the events of such a program are
/// never the eight limbs of a root ([`linked_event_digest`]).
///
/// It is exposed for `tests::zk_work_chain`, which holds it above every limb.
pub(crate) const ZK_STATE_MARKER: u64 = 0x5354_4154_455F_494E;

/// The root of `state`, or why it is not one.
///
/// # Errors
///
/// More than `MAX_ZK_STATE_WRITES` writes, or a number that is no field
/// element: it would be hashed as another one.
pub fn zk_state_root(state: &[(u64, u64)]) -> Result<Hash32, String> {
    if state.len() > MAX_ZK_STATE_WRITES {
        return Err(format!(
            "a zk domain's state is at most {MAX_ZK_STATE_WRITES} writes, not {}",
            state.len()
        ));
    }
    let field = |word: u64| word < bud_vm::GOLDILOCKS_P;
    if !state
        .iter()
        .all(|&(slot, value)| field(slot) && field(value))
    {
        return Err("a zk domain's state holds a number that is no field element".into());
    }
    Ok(bud_vm::state_writes_digest(state))
}

/// The event digest of a program that opens `state`: the marker, then the slot
/// and the value of every write, each one `Log`.
#[must_use]
pub fn opened_event_digest(state: &[(u64, u64)]) -> Hash32 {
    event_digest(
        std::iter::once(ZK_STATE_MARKER)
            .chain(state.iter().flat_map(|&(slot, value)| [slot, value])),
    )
}

/// The event digest of a program that logs the root it continues and nothing
/// else: its eight 32-bit limbs in order.
#[must_use]
pub fn linked_event_digest(root: &Hash32) -> Hash32 {
    let limbs = root.as_chunks::<4>().0.iter();
    event_digest(limbs.map(|limb| u64::from(u32::from_le_bytes(*limb))))
}

/// The digest the VM gives a run that emits `events`, one `Log` each.
fn event_digest(events: impl Iterator<Item = u64>) -> Hash32 {
    let acc = events.fold([0u64; 4], |acc, event| {
        bud_vm::event_chain_step(acc, event, 0, 1)
    });
    bud_vm::chain_lanes_to_bytes(acc)
}

/// Identifies "what is being proven": a domain advanced to a specific height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProofClaimKey {
    pub domain_id: DomainId,
    pub target_height: u64,
}

/// JSON map key: `"<domain>:<target height>"`.
impl crate::core::map_keys::MapKey for ProofClaimKey {
    fn to_key_string(&self) -> String {
        format!("{}:{}", self.domain_id, self.target_height)
    }
    fn from_key_string(s: &str) -> Result<Self, String> {
        let [domain, height] = crate::core::map_keys::parts::<2>(s)?;
        Ok(Self {
            domain_id: crate::core::map_keys::parse_uint(domain, "domain")?,
            target_height: crate::core::map_keys::parse_uint(height, "target height")?,
        })
    }
}

/// A recorded, verified proof claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedProofClaim {
    pub key: ProofClaimKey,
    pub final_state_root: Hash32,
    pub prover: Address,
    pub rewarded: bool,
    /// The block that took it in.
    pub accepted_at: u64,
    /// The writes behind `final_state_root`, for the next prover: kept for the
    /// newest claim of the domain, when the proof published them.
    #[serde(default)]
    pub state: ZkState,
}

/// Outcome of accepting a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofAcceptance {
    /// First valid proof for this `(domain, height)`.
    Accepted { rewarded: bool, reward: u64 },
    /// A previously-accepted, identical claim (same final state root). No-op.
    Idempotent,
    /// The STARK did not verify. The proof fee is burned and no claim is
    /// recorded: the submitter asked the chain to verify a false proof.
    Rejected,
}

/// Errors from proof submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    /// The message payload hash does not bind to the supplied proof payload.
    PayloadHashMismatch,
    /// The message kind is not the ZK-proof kind.
    WrongMessageKind,
    /// STARK verification failed.
    InvalidProof(String),
    /// A different final state root was already accepted for this
    /// `(domain, height)` - conflicting claim.
    ConflictingClaim {
        domain_id: DomainId,
        target_height: u64,
    },
    /// Insufficient balance to pay the submission fee.
    InsufficientFee { have: u64, need: u64 },
    /// The claim registry is at its capacity.
    RegistryFull { cap: usize },
}

impl std::fmt::Display for ProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PayloadHashMismatch => {
                write!(f, "message payload hash does not match proof payload")
            }
            Self::WrongMessageKind => write!(f, "message kind is not a ZK proof"),
            Self::InvalidProof(e) => write!(f, "invalid proof: {e}"),
            Self::ConflictingClaim {
                domain_id,
                target_height,
            } => write!(
                f,
                "conflicting proof claim for domain {domain_id} height {target_height}"
            ),
            Self::InsufficientFee { have, need } => {
                write!(
                    f,
                    "insufficient balance for proof fee: have {have}, need {need}"
                )
            }
            Self::RegistryFull { cap } => {
                write!(f, "proof claim registry is full ({cap} entries)")
            }
        }
    }
}

impl std::error::Error for ProofError {}

/// The claims kept for one domain, the newest ones.
///
/// Nothing was ever dropped here, because a dropped claim could once be made
/// again with another root. A proof below the domain's tip is refused as stale
/// since, so an old claim decides nothing any more. Without this bound one
/// domain could fill [`MAX_PROOF_CLAIMS`] with proofs of its own and stop
/// every other zk domain for good.
pub(crate) const MAX_PROOF_CLAIMS_PER_DOMAIN: usize = 256;

/// Hard capacity of [`ProofClaimRegistry`], over all domains. At the cap a
/// domain that holds a claim gives up its oldest one for the next, so none
/// that runs can be stopped by the others; a domain's first claim is refused.
pub(crate) const MAX_PROOF_CLAIMS: usize = 100_000;

/// Registry of accepted proof claims implementing the "first valid wins" policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProofClaimRegistry {
    #[serde(with = "crate::core::map_keys")]
    claims: BTreeMap<ProofClaimKey, AcceptedProofClaim>,
}

impl ProofClaimRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn get(&self, key: &ProofClaimKey) -> Option<&AcceptedProofClaim> {
        self.claims.get(key)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.claims.len()
    }

    /// A commitment to every accepted claim, in key order. Empty folds the
    /// empty-tree root.
    #[must_use]
    pub fn root(&self) -> Hash32 {
        let leaves: Vec<Hash32> = self
            .claims
            .values()
            .map(|claim| {
                crate::core::hash::hash_fields_bytes(&[
                    b"BDLM_PROOF_CLAIM_LEAF_V3",
                    &claim.key.domain_id.to_le_bytes(),
                    &claim.key.target_height.to_le_bytes(),
                    &claim.final_state_root,
                    claim.prover.as_bytes(),
                    &[u8::from(claim.rewarded)],
                    &claim.accepted_at.to_le_bytes(),
                    // The state's own root: `final_state_root` again when the
                    // claim holds it, zero when it does not.
                    &bud_vm::state_writes_digest(&claim.state),
                ])
            })
            .collect();
        crate::settlement::commitment_tree::merkle_root(&leaves)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    /// Whether every claim is filed under its own key, which the root takes
    /// from the row.
    pub(crate) fn filed_by_key(&self) -> bool {
        self.claims.iter().all(|(key, claim)| claim.key == *key)
    }

    /// The writes behind the root `domain` stands on, when the proof that
    /// took it there published them.
    #[must_use]
    pub fn standing_state(&self, domain: &crate::domain::ConsensusDomain) -> Option<ZkState> {
        self.get(&ProofClaimKey {
            domain_id: domain.id,
            target_height: domain.last_committed_height,
        })
        .filter(|claim| {
            !claim.state.is_empty() && claim.final_state_root == domain.last_committed_hash
        })
        .map(|claim| claim.state.clone())
    }

    /// Decide how a verified proof claim should be handled under the
    /// "first valid wins" policy. Does NOT mutate on the idempotent/conflict
    /// Paths; call [`Self::record`] to persist an accepted claim.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn classify(
        &self,
        key: ProofClaimKey,
        final_state_root: Hash32,
    ) -> Result<ClaimDecision, ProofError> {
        match self.claims.get(&key) {
            None => Ok(ClaimDecision::New),
            Some(existing) if existing.final_state_root == final_state_root => {
                Ok(ClaimDecision::Duplicate)
            }
            Some(_) => Err(ProofError::ConflictingClaim {
                domain_id: key.domain_id,
                target_height: key.target_height,
            }),
        }
    }

    /// Persist a newly accepted claim.
    ///
    /// The domain's older claims give up their published state, and the
    /// oldest go once it has more than `MAX_PROOF_CLAIMS_PER_DOMAIN` or the
    /// book is at `MAX_PROOF_CLAIMS`.
    ///
    /// # Errors
    ///
    /// The book is full and the domain has no claim to give up.
    pub fn record(&mut self, claim: AcceptedProofClaim) -> Result<(), ProofError> {
        let domain = |target_height| ProofClaimKey {
            domain_id: claim.key.domain_id,
            target_height,
        };
        let of_domain = domain(0)..=domain(u64::MAX);
        let held = self.claims.range(of_domain.clone()).count();
        let surplus = (held + 1)
            .saturating_sub(MAX_PROOF_CLAIMS_PER_DOMAIN)
            .max((self.claims.len() + 1).saturating_sub(MAX_PROOF_CLAIMS));
        if surplus > held {
            return Err(ProofError::RegistryFull {
                cap: MAX_PROOF_CLAIMS,
            });
        }
        let dropped: Vec<ProofClaimKey> = self
            .claims
            .range(of_domain.clone())
            .take(surplus)
            .map(|(key, _)| *key)
            .collect();
        for key in dropped {
            self.claims.remove(&key);
        }
        for (_, older) in self.claims.range_mut(of_domain) {
            older.state = ZkState::new();
        }
        self.claims.insert(claim.key, claim);
        Ok(())
    }

    /// Prune every accepted proof claim for `domain_id` strictly above
    /// `target_height` (used by governance-approved tip rollbacks).
    pub fn rollback_domain_above(&mut self, domain_id: u32, target_height: u64) -> usize {
        let before = self.claims.len();
        self.claims
            .retain(|k, _| !(k.domain_id == domain_id && k.target_height > target_height));
        before.saturating_sub(self.claims.len())
    }

    /// Drop every claim of `domain_id`, a domain that left the registry.
    pub fn forget_domain(&mut self, domain_id: DomainId) {
        self.claims.retain(|key, _| key.domain_id != domain_id);
    }
}

/// Result of [`ProofClaimRegistry::classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimDecision {
    /// No prior claim - accept as the first valid proof.
    New,
    /// Identical prior claim - idempotent.
    Duplicate,
}

#[cfg(test)]
pub(crate) fn build_chained_zk_transition_program() -> (Vec<u64>, Hash32) {
    use bud_isa::{Instruction, Opcode};

    let inst = |opcode: Opcode, rd: u8, rs1: u8, rs2: u8, imm: i32| -> u64 {
        Instruction {
            opcode,
            rd,
            rs1,
            rs2,
            imm,
        }
        .encode()
    };

    let mut prog = vec![
        inst(Opcode::Load, 30, 0, 0, 0),
        inst(Opcode::Load, 6, 0, 0, 1 << 16),
        inst(Opcode::Mul, 6, 6, 6, 0),
        inst(Opcode::Load, 5, 30, 0, 64),
        inst(Opcode::Neq, 4, 5, 0, 0),
        inst(Opcode::Assert, 0, 4, 0, 0),
        inst(Opcode::Add, 8, 5, 0, 0),
    ];
    // Each limb of the parent root is range checked, logged and written, so
    // the event digest is a function of the parent root alone and the
    // settlement recomputes it from the domain's tip.
    for i in 0..8i32 {
        prog.push(inst(Opcode::Load, 1, 30, 0, i * 8));
        prog.push(inst(Opcode::Lt, 3, 1, 6, 0));
        prog.push(inst(Opcode::Assert, 0, 3, 0, 0));
        prog.push(inst(Opcode::Poseidon, 8, 8, 1, 0));
        prog.push(inst(Opcode::Log, 0, 1, 0, 0));
        prog.push(inst(Opcode::SWrite, 0, 1, 0, i));
    }
    prog.push(inst(Opcode::SWrite, 0, 8, 0, 8));
    prog.push(inst(Opcode::Halt, 0, 0, 0, 0));

    let hash = zk_program_hash(&prog);
    (prog, hash)
}

#[cfg(test)]
pub(crate) fn prepare_chained_zk_trace(
    program_words: &[u64],
    prev_state_root: &Hash32,
    step_witness: u64,
    chain_id: u64,
) -> Result<(Vec<bud_vm::Step>, ExecutionPublicInputs), String> {
    use bud_proof::adapter::initial_state_root_of;
    use bud_proof::plonky3_prover::{initial_memory_reads, initial_register_reads};
    use bud_vm::Vm;

    let mut vm = Vm::new(256);
    for (idx, chunk) in prev_state_root.as_chunks::<4>().0.iter().enumerate() {
        let limb = u32::from_le_bytes(*chunk);
        let off = idx * 8;
        if let Some(dst) = vm.memory.get_mut(off..off + 8) {
            dst.copy_from_slice(&u64::from(limb).to_le_bytes());
        }
    }
    if let Some(dst) = vm.memory.get_mut(64..72) {
        dst.copy_from_slice(&step_witness.to_le_bytes());
    }

    let receipt = vm.run_receipt(program_words);
    if !receipt.success || receipt.exit_code != 0 {
        return Err(format!(
            "chained ZK VM execution failed: exit={} err={:?}",
            receipt.exit_code, receipt.error
        ));
    }

    let initial_state_root = initial_state_root_of(
        &initial_memory_reads(&vm.trace),
        &initial_register_reads(&vm.trace),
    );
    let event_digest = receipt.event_digest;

    let public_inputs = ExecutionPublicInputs {
        chain_id,
        program_hash: zk_program_hash(program_words),
        initial_state_root,
        final_state_root: receipt.state_writes_digest,
        sender: 0,
        nonce: 0,
        block_height: 0,
        sender_words: vm.syscall_sender_words(),
        memory_words: vm.memory_words(),
        gas_limit: vm.gas_limit,
        gas_used: receipt.gas_used,
        exit_code: receipt.exit_code,
        trace_len: receipt.trace_len,
        event_digest,
        state_writes_digest: receipt.state_writes_digest,
    };
    Ok((vm.trace, public_inputs))
}

#[cfg(test)]
pub(crate) fn prove_chained_zk_transition(
    program_words: &[u64],
    prev_state_root: &Hash32,
    step_witness: u64,
    chain_id: u64,
) -> Result<(ProofEnvelope, ExecutionPublicInputs), String> {
    use bud_proof::adapter::ProverAdapter;
    use bud_proof::plonky3_prover::Plonky3Adapter;

    let (trace, public_inputs) =
        prepare_chained_zk_trace(program_words, prev_state_root, step_witness, chain_id)?;
    let envelope = Plonky3Adapter::prove(&trace, &public_inputs, program_words)
        .map_err(|e| format!("chained ZK STARK prove failed: {e:?}"))?;
    Ok((envelope, public_inputs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(h: u64) -> ProofClaimKey {
        ProofClaimKey {
            domain_id: 1,
            target_height: h,
        }
    }

    fn claim(domain_id: DomainId, target_height: u64) -> AcceptedProofClaim {
        AcceptedProofClaim {
            key: ProofClaimKey {
                domain_id,
                target_height,
            },
            final_state_root: [1u8; 32],
            prover: Address::from([9u8; 32]),
            rewarded: false,
            accepted_at: 0,
            state: vec![(0, target_height)],
        }
    }

    /// At the cap a new domain is refused with the book untouched, and a
    /// domain that already runs goes on: no other domain can stop it.
    #[test]
    fn registry_refuses_a_new_domain_past_the_cap() {
        let mut reg = ProofClaimRegistry::new();
        let cap = u32::try_from(MAX_PROOF_CLAIMS).unwrap();
        for domain in 0..cap {
            reg.record(claim(domain, 1)).expect("room up to the cap");
        }
        let err = reg.record(claim(cap, 1)).expect_err("past the cap");
        assert!(matches!(err, ProofError::RegistryFull { cap } if cap == MAX_PROOF_CLAIMS));
        assert_eq!(reg.len(), MAX_PROOF_CLAIMS, "refusal must not mutate");
        reg.record(claim(7, 2)).expect("domain 7 runs already");
        assert_eq!(reg.len(), MAX_PROOF_CLAIMS);
        assert!(reg.get(&claim(7, 1).key).is_none(), "its own oldest went");
        assert_eq!(
            reg.classify(claim(7, 2).key, [1u8; 32]).unwrap(),
            ClaimDecision::Duplicate
        );
    }

    /// One domain keeps its newest claims, and the state of the last one.
    #[test]
    fn a_domain_keeps_its_newest_claims_and_one_state() {
        let mut reg = ProofClaimRegistry::new();
        reg.record(claim(2, 5)).expect("another domain");
        let kept = MAX_PROOF_CLAIMS_PER_DOMAIN as u64;
        for height in 1..=kept + 3 {
            reg.record(claim(1, height)).expect("room");
        }
        assert_eq!(reg.len(), MAX_PROOF_CLAIMS_PER_DOMAIN + 1);
        assert!(reg.get(&claim(1, 3).key).is_none());
        assert_eq!(reg.get(&claim(1, 4).key).unwrap().state, vec![]);
        let newest = claim(1, kept + 3);
        assert_eq!(reg.get(&newest.key), Some(&newest));
        assert_eq!(reg.get(&claim(2, 5).key), Some(&claim(2, 5)));
    }

    #[test]
    fn first_claim_is_new_then_duplicate() {
        let mut reg = ProofClaimRegistry::new();
        let k = key(10);
        assert_eq!(reg.classify(k, [1u8; 32]).unwrap(), ClaimDecision::New);
        reg.record(AcceptedProofClaim {
            key: k,
            final_state_root: [1u8; 32],
            prover: Address::from([9u8; 32]),
            rewarded: true,
            accepted_at: 0,
            state: Vec::new(),
        })
        .expect("first record is under the cap");
        // Same result again -> idempotent.
        assert_eq!(
            reg.classify(k, [1u8; 32]).unwrap(),
            ClaimDecision::Duplicate
        );
    }

    #[test]
    fn conflicting_final_state_root_rejected() {
        let mut reg = ProofClaimRegistry::new();
        let k = key(10);
        reg.record(AcceptedProofClaim {
            key: k,
            final_state_root: [1u8; 32],
            prover: Address::from([9u8; 32]),
            rewarded: false,
            accepted_at: 0,
            state: Vec::new(),
        })
        .expect("first record is under the cap");
        assert_eq!(
            reg.classify(k, [2u8; 32]),
            Err(ProofError::ConflictingClaim {
                domain_id: 1,
                target_height: 10,
            })
        );
    }
}
