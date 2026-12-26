//! Multi-prover quorum rounds on the consensus intake: the production home
//! of the `quorum` module's rules.
//!
//! # Why the intake needs rounds at all
//!
//! `IntakeState::submit_evidence` answers one question: is this evidence a
//! valid proof under the domain's declared rules. For a *proven* domain that
//! is the whole story. For a *vote-based* domain it is not - the adapter
//! checks the signatures, but which finalised header the prover chose to
//! carry is the prover's choice, and provers can disagree. The `quorum`
//! module states the resolution rules; this module gives them the thing they
//! were missing: a place where several provers' answers about the same
//! external height actually accumulate.
//!
//! # The shape of a round
//!
//! A round is keyed by `(domain, height)`. Provers submit their evidence
//! through [`QuorumRounds::submit`]; each submission is verified by the
//! domain's adapter exactly as a single submission would be, and the result
//! is folded into the round as an [`Answer`]:
//!
//! - verification succeeded -> `Answer::Claim(state_root)` - the claim is
//!   the root, because that is the thing Budlum would commit to;
//! - the adapter refused for a reason about the claim -> a
//!   `ConsensusRefusal` with the mapped [`RefusalKind`];
//! - the adapter could not answer for a reason about itself
//!   (`Unavailable`, `Crypto` with no verifier installed) ->
//!   `Answer::Infrastructure`, which never counts as a participant.
//!
//! The round decides through [`decide`] under the domain's stored
//! [`QuorumPolicy`]. Nothing is committed until the round returns
//! `AgreedClaim`; an `AgreedRefusal` closes the round negatively (the
//! external evidence is bad - that is an answer); `Dispute` freezes the
//! round for the challenge game and marks the domain faulted, because two
//! bonded provers carrying different finalised headers at the same height
//! is exactly the situation the fault state exists to describe.
//!
//! # What a round refuses
//!
//! - a second answer from the same prover in the same round: one bond, one
//!   voice - resubmission would let a single operator manufacture agreement;
//! - answers after the round decided: a decided round is a fact, and facts
//!   do not take late votes;
//! - more answers than `max_participants`: the policy's bound is the
//!   memory bound.
//!
//! # Determinism
//!
//! Rounds are `BTreeMap`-keyed and answers are folded in submission order,
//! which is block order once this sits behind the chain actor. Two nodes
//! that saw the same submissions in the same order hold the same rounds;
//! the round state is part of [`super::intake::IntakeState`]'s serialized
//! form and therefore inside `state_digest`.

use crate::core::address::Address;
use crate::cross_domain::external::quorum::{
    decide, group_answers, lead_is_unassailable, seats_taken, Answer, AnswerGroup, QuorumOutcome,
    QuorumPolicy,
};
use crate::cross_domain::external::selftest::RefusalKind;
use crate::cross_domain::external::spec::{
    AdapterError, DomainKey, FinalityAttestation, RawConsensusEvidence,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One prover's recorded participation in one round.
///
/// Records who answered, what the
/// fold saw, and the digest of the evidence they carried. The digest stays
/// so a later challenge can name the exact bytes a slashing is about. When
/// the answer is a claim, the attestation the adapter produced travels with
/// the entry: the round's product must be readable from the round itself,
/// not reconstructed from a registry that may have moved on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundEntry {
    pub prover: Address,
    pub answer: Answer,
    pub evidence_digest: [u8; 32],
    /// Submitter-independent payload substance digest so `AgreedRefusal` closes
    /// every refused payload recorded in the round, not only the closing vote.
    #[serde(default)]
    pub substance_digest: [u8; 32],
    pub attestation: Option<Box<FinalityAttestation>>,
}

/// The lifecycle of one `(domain, height)` round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoundState {
    /// Answers are still being collected.
    Open,
    /// Enough provers agreed on one claim; the attestation is the round's
    /// product and the height is committable.
    AgreedClaim {
        claim: [u8; 32],
        count: usize,
        /// The attestation of the first prover inside the winning group, in
        /// arrival order. Every member of the group derived the same root;
        /// the first arrival is the deterministic representative.
        attestation: Box<FinalityAttestation>,
    },
    /// Enough provers refused the same way. Negative knowledge, kept: the
    /// evidence for this height is bad under the declared rules.
    AgreedRefusal { kind: RefusalKind, count: usize },
    /// Valid participants disagreed and no group reached the threshold. The
    /// round freezes here; resolution belongs to the challenge game
    /// (`slash_external_prover`), not to more votes.
    Disputed,
}

/// One quorum round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumRound {
    pub domain: DomainKey,
    pub height: u64,
    pub state: RoundState,
    pub entries: Vec<RoundEntry>,
    /// Height of the local chain when the round opened, for staleness
    /// sweeping: a round nobody finished is not kept forever.
    pub opened_at: u64,
    /// Submitter-independent [`RawConsensusEvidence::substance_digest`] values
    /// already answered with [`RoundState::AgreedRefusal`] at this height,
    /// the newest `MAX_REFUSED_SUBSTANCES_PER_ROUND` of them. Prevents rotating
    /// prover addresses from reopening a refused round with identical payload
    /// bytes while still letting genuinely distinct evidence, and any evidence
    /// that verifies, go on with the vote.
    #[serde(default)]
    pub refused_substances: Vec<[u8; 32]>,
}

impl QuorumRound {
    /// The answers as the quorum module wants them.
    fn answers(&self) -> Vec<Answer> {
        self.entries.iter().map(|e| e.answer).collect()
    }

    /// Whether this prover already answered. One bond, one voice.
    fn has_answered(&self, prover: &Address) -> bool {
        self.entries.iter().any(|e| e.prover == *prover)
    }

    /// The round as a watcher sees it: the current groups, how many
    /// answers were infrastructure failures (never participants), whether
    /// the leading group can still be caught, and whether the snapshot
    /// already constitutes a decision under the policy. This is the read
    /// the RPC surface serves to a submitter whose evidence returned
    /// "round pending".
    #[must_use]
    pub fn progress(&self, policy: &QuorumPolicy) -> RoundProgress {
        let answers = self.answers();
        let (standings, infrastructure_failures) = group_answers(&answers);
        // The seats a claim can still take: refusals sit in their own pool.
        let remaining = policy
            .max_participants
            .saturating_sub(seats_taken(&answers, true));
        RoundProgress {
            lead_unassailable: lead_is_unassailable(&answers, policy, remaining),
            decided: decide(&answers, policy).decided(),
            remaining_seats: remaining,
            infrastructure_failures,
            standings,
        }
    }
}

/// A watcher's snapshot of one round, produced by [`QuorumRound::progress`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundProgress {
    /// Whether the leading group can no longer be caught or tied by the
    /// seats that remain. `true` means the outcome is already inevitable.
    pub lead_unassailable: bool,
    /// Whether this snapshot is a decision the policy would act on.
    pub decided: bool,
    /// Seats the policy still admits.
    pub remaining_seats: usize,
    /// Answers that never counted as participants.
    pub infrastructure_failures: usize,
    /// The groups, largest first, exactly as the quorum rules group them.
    pub standings: Vec<AnswerGroup>,
}

/// What went wrong at the round boundary. Distinct from the intake's own
/// error: a refusal here means the answer never entered a round.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoundError {
    #[error("no external domain is registered under this key")]
    UnknownDomain,
    #[error("this domain has no quorum policy; single-submission is its path")]
    NoQuorumPolicy,
    #[error("prover already answered in this round; one bond, one voice")]
    DuplicateAnswer,
    #[error("round is already decided: {state}")]
    RoundClosed { state: String },
    #[error("round is full: the policy admits {max} participants")]
    RoundFull { max: usize },
    #[error("too many open rounds ({max}) already hold in-progress votes")]
    TooManyOpenRounds { max: usize },
    /// Bytes that cannot be read as evidence
    /// at all are the caller's problem, never a vote. They must not open a
    /// round or count toward any threshold.
    #[error("the bytes are not evidence and cannot vote: {reason}")]
    NotAVote { reason: String },
}

/// The quorum layer of the intake: policies per domain, live rounds, and the
/// fold from adapter results to answers. Owned by `IntakeState`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumRounds {
    /// The quorum policy each vote-based domain runs under. Registered
    /// domains without an entry here use the single-submission path; a
    /// proven domain never needs one (a proof does not become truer when
    /// several people carry it).
    #[serde(with = "crate::core::map_keys")]
    pub policies: BTreeMap<DomainKey, QuorumPolicy>,
    /// Live and recently decided rounds, keyed by domain and external
    /// height. Kept decided until swept so the RPC surface can show what a
    /// round concluded and why.
    #[serde(with = "crate::core::map_keys")]
    pub rounds: BTreeMap<RoundKey, QuorumRound>,
}

/// The key of one round: which domain, which external height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RoundKey {
    pub domain: DomainKey,
    pub height: u64,
}

/// JSON map key: `"<domain hex>:<height>"`.
impl crate::core::map_keys::MapKey for RoundKey {
    fn to_key_string(&self) -> String {
        format!("{}:{}", hex::encode(self.domain.0), self.height)
    }
    fn from_key_string(s: &str) -> Result<Self, String> {
        let [domain, height] = crate::core::map_keys::parts::<2>(s)?;
        Ok(Self {
            domain: DomainKey(crate::core::map_keys::parse_hex32(domain)?),
            height: crate::core::map_keys::parse_uint(height, "height")?,
        })
    }
}

/// How many local blocks a decided or stale round is kept before sweeping.
///
/// Undecided rounds older than this are also swept: a round that never
/// gathered a quorum is itself information, but unbounded retention is a
/// memory promise nobody made.
pub const ROUND_RETENTION_BLOCKS: u64 = 10_000;

impl QuorumRounds {
    /// Installs (or replaces) the quorum policy of one domain. Policy
    /// installation is a consensus action for the same reason registration
    /// is: two nodes disagreeing about the threshold decide differently.
    pub(super) fn set_policy(&mut self, domain: DomainKey, policy: QuorumPolicy) {
        self.policies.insert(domain, policy);
    }

    /// The policy of a domain, if it runs quorum rounds.
    #[must_use]
    pub fn policy_of(&self, domain: &DomainKey) -> Option<&QuorumPolicy> {
        self.policies.get(domain)
    }

    /// Folds one adapter result into the round for `(domain, height)`,
    /// creating the round if it is new, and re-decides the round.
    ///
    /// `verified` is the adapter's verdict on this prover's evidence,
    /// produced by the caller (the intake, which owns adapter construction).
    /// This function never verifies anything itself: it is the bookkeeping
    /// between verdicts and outcomes, and keeping crypto out of it is what
    /// makes its determinism reviewable.
    ///
    /// # Errors
    ///
    /// [`RoundError`] when the answer cannot enter the round. An error here
    /// leaves the round untouched.
    pub fn submit(
        &mut self,
        domain: DomainKey,
        evidence: &RawConsensusEvidence,
        verified: &Result<FinalityAttestation, AdapterError>,
        local_height: u64,
    ) -> Result<RoundState, RoundError> {
        let Some(policy) = self.policies.get(&domain).copied() else {
            return Err(RoundError::NoQuorumPolicy);
        };
        // Bytes the adapter cannot even read
        // are not answers about a claim. Folding them in as refusal votes let
        // one bonded prover open a retained round per garbage height and
        // close a real height with a refusal quorum before honest evidence
        // arrived. The boundary check runs BEFORE the round exists.
        if let Err(err) = verified {
            if is_not_a_vote(err) {
                return Err(RoundError::NotAVote {
                    reason: err.to_string(),
                });
            }
        }
        let height = evidence.declared_height;
        let digest = evidence.digest();
        let substance = evidence.substance_digest();
        let key = RoundKey { domain, height };
        if let Some(round) = self.rounds.get_mut(&key) {
            // An AgreedRefusal answers the consensus substance that was
            // submitted, independent of which bonded address carried it.
            // Rotating submitter addresses on the same refused payload
            // stays closed while it is refused; genuinely distinct evidence
            // at the same height reopens the vote. So does evidence that
            // verifies now, whatever was said of the same bytes before: a
            // refusal can come from the clock or the version window, and
            // provers who carried a proof too early would otherwise bar it
            // for everybody. The claims already given stay in the round, or
            // provers refusing their own bytes could wipe them every time.
            use subtle::ConstantTimeEq;
            let seen_digest = round
                .entries
                .iter()
                .any(|e| bool::from(e.evidence_digest.ct_eq(&digest)));
            let seen_substance = round
                .refused_substances
                .iter()
                .any(|s| bool::from(s.ct_eq(&substance)));
            if matches!(round.state, RoundState::AgreedRefusal { .. })
                && (verified.is_ok() || (!seen_digest && !seen_substance))
            {
                round
                    .entries
                    .retain(|e| matches!(e.answer, Answer::Claim(_)));
                round.state = RoundState::Open;
                round.opened_at = local_height;
            } else if !matches!(round.state, RoundState::Open) {
                return Err(RoundError::RoundClosed {
                    state: state_name(&round.state).to_string(),
                });
            }
        } else {
            // Only rounds still awaiting a decision occupy a cap slot;
            // decided (`AgreedClaim`, `AgreedRefusal`) or `Disputed` rounds
            // have closed voting and must not starve future heights (CWE-400).
            // Bound each prover's share of open rounds and never evict a
            // round that already holds another prover's collected vote.
            let submitter = evidence.submitter;
            let no_other_prover = |r: &QuorumRound| r.entries.iter().all(|e| e.prover == submitter);
            let prover_open = self
                .rounds
                .iter()
                .filter(|(k, r)| {
                    k.domain == domain
                        && matches!(r.state, RoundState::Open)
                        && r.entries.iter().any(|e| e.prover == submitter)
                })
                .count();
            let open = self
                .rounds
                .iter()
                .filter(|(k, r)| k.domain == domain && matches!(r.state, RoundState::Open))
                .count();
            let evict_key = if prover_open >= MAX_OPEN_ROUNDS_PER_PROVER {
                let Some(own_oldest) = self
                    .rounds
                    .iter()
                    .filter(|(k, r)| {
                        k.domain == domain
                            && matches!(r.state, RoundState::Open)
                            && !r.entries.is_empty()
                            && no_other_prover(r)
                    })
                    .min_by_key(|(k, r)| (r.opened_at, **k))
                    .map(|(k, _)| *k)
                else {
                    return Err(RoundError::TooManyOpenRounds {
                        max: MAX_OPEN_ROUNDS_PER_PROVER,
                    });
                };
                Some(own_oldest)
            } else if open >= MAX_OPEN_ROUNDS_PER_DOMAIN {
                let Some(oldest) = self
                    .rounds
                    .iter()
                    .filter(|(k, r)| {
                        k.domain == domain
                            && matches!(r.state, RoundState::Open)
                            && no_other_prover(r)
                    })
                    .min_by_key(|(k, r)| (r.opened_at, **k))
                    .map(|(k, _)| *k)
                else {
                    return Err(RoundError::TooManyOpenRounds {
                        max: MAX_OPEN_ROUNDS_PER_DOMAIN,
                    });
                };
                Some(oldest)
            } else {
                None
            };
            if let Some(victim) = evict_key {
                self.rounds.remove(&victim);
            }
            self.rounds.insert(
                key,
                QuorumRound {
                    domain,
                    height,
                    state: RoundState::Open,
                    entries: Vec::new(),
                    opened_at: local_height,
                    refused_substances: Vec::new(),
                },
            );
        }
        let Some(round) = self.rounds.get_mut(&key) else {
            // The round was created or reopened above; a missing one here is
            // an invariant break and refuses rather than panics.
            return Err(RoundError::RoundClosed {
                state: "vanished".to_string(),
            });
        };
        if round.has_answered(&evidence.submitter) {
            return Err(RoundError::DuplicateAnswer);
        }
        let (answer, attestation) = match verified {
            Ok(attestation) => (
                Answer::Claim(attestation.claim_digest()),
                Some(Box::new(attestation.clone())),
            ),
            Err(err) => (answer_of_error(err), None),
        };
        // Seats are counted per kind of answer, each kind under the policy's
        // cap: refusals take no seat a claim needs, so provers carrying bytes
        // that merely fail cannot fill the round before the honest claims
        // arrive, and the round stays bounded.
        let is_claim = matches!(answer, Answer::Claim(_));
        if seats_taken(&round.answers(), is_claim) >= policy.max_participants {
            return Err(RoundError::RoundFull {
                max: policy.max_participants,
            });
        }
        round.entries.push(RoundEntry {
            prover: evidence.submitter,
            answer,
            evidence_digest: digest,
            substance_digest: substance,
            attestation,
        });

        let outcome = decide(&round.answers(), &policy);
        round.state = match outcome {
            QuorumOutcome::AgreedClaim { claim, count } => {
                // The representative attestation: the first entry in arrival
                // order whose full claim digest matches the winner. Arrival
                // order is block order behind the chain actor, so every node
                // picks the same representative.
                // A winning claim with no stored attestation cannot happen,
                // yet keeping the round open refuses safely without aborting.
                find_attestation(&round.entries, claim).map_or(RoundState::Open, |attestation| {
                    RoundState::AgreedClaim {
                        claim,
                        count,
                        attestation,
                    }
                })
            }
            QuorumOutcome::AgreedRefusal { kind, count } => {
                use subtle::ConstantTimeEq;
                let refused_list: Vec<[u8; 32]> = round
                    .entries
                    .iter()
                    .filter(|e| matches!(e.answer, Answer::ConsensusRefusal(_)))
                    .map(|e| e.substance_digest)
                    .collect();
                for sub in refused_list {
                    if bool::from(sub.ct_eq(&[0u8; 32])) {
                        continue;
                    }
                    let already = round
                        .refused_substances
                        .iter()
                        .any(|s| bool::from(s.ct_eq(&sub)));
                    if !already {
                        // The oldest is forgotten when the list is full. A
                        // full list that closed the round would let its
                        // authors close the height.
                        if round.refused_substances.len() >= MAX_REFUSED_SUBSTANCES_PER_ROUND {
                            round.refused_substances.remove(0);
                        }
                        round.refused_substances.push(sub);
                    }
                }
                RoundState::AgreedRefusal { kind, count }
            }
            QuorumOutcome::Dispute { ref groups } => {
                // `decide` sees a snapshot; the round sees time. Two cases:
                //
                // - two or more groups already AT the threshold: a tie, and
                //   more votes cannot un-reach a threshold - permanent, so
                //   the round freezes for the challenge game now;
                // - no group at the threshold yet: only a dispute if no
                //   group can still get there with the seats that remain -
                //   otherwise the round stays open and waits, because
                //   waiting costs nothing and a frozen round costs a
                //   challenge game.
                let at_threshold = groups
                    .iter()
                    .filter(|g| g.count >= policy.agreement_threshold)
                    .count();
                let answers = round.answers();
                let can_reach = |claim: bool| {
                    let remaining = policy
                        .max_participants
                        .saturating_sub(seats_taken(&answers, claim));
                    let best = groups
                        .iter()
                        .filter(|g| matches!(g.answer, Answer::Claim(_)) == claim)
                        .map(|g| g.count)
                        .max()
                        .unwrap_or(0);
                    remaining > 0 && best.saturating_add(remaining) >= policy.agreement_threshold
                };
                if at_threshold >= 2 {
                    RoundState::Disputed
                } else if can_reach(true)
                    || (groups
                        .iter()
                        .any(|g| matches!(g.answer, Answer::ConsensusRefusal(_)))
                        && can_reach(false))
                {
                    // A claim can still reach the threshold, or a refusal
                    // already standing can: waiting costs nothing. Rival
                    // claims that can no longer reach it, with no refusal in
                    // sight, are a dispute now.
                    RoundState::Open
                } else {
                    RoundState::Disputed
                }
            }
            QuorumOutcome::LowParticipants { .. } | QuorumOutcome::NoValidParticipants { .. } => {
                RoundState::Open
            }
            QuorumOutcome::TooManyParticipants { .. } => RoundState::Disputed,
        };
        Ok(round.state.clone())
    }

    /// Sweeps rounds older than [`ROUND_RETENTION_BLOCKS`]. Called from the
    /// same block-commit hook that drives the registry clock.
    ///
    /// A `Disputed` round is evidence of why its domain is faulted, so it
    /// stays for as long as the domain does (`Self::close_disputes`).
    pub fn sweep(&mut self, local_height: u64) {
        self.rounds.retain(|_, round| {
            matches!(round.state, RoundState::Disputed)
                || local_height.saturating_sub(round.opened_at) <= ROUND_RETENTION_BLOCKS
        });
    }

    /// Drop the disputed rounds of a domain that is no longer faulted: it was
    /// readmitted or retired. The history of the domain keeps the reason, and
    /// a readmitted domain may answer for the disputed height again.
    pub(crate) fn close_disputes(&mut self, domain: &DomainKey) {
        self.rounds.retain(|key, round| {
            key.domain != *domain || !matches!(round.state, RoundState::Disputed)
        });
    }

    /// Forget the rule and the rounds of a domain registered anew: the seats
    /// and the answers were those of provers that are gone.
    pub(super) fn forget(&mut self, domain: &DomainKey) {
        self.policies.remove(domain);
        self.rounds.retain(|key, _| key.domain != *domain);
    }

    /// Forget the agreement at `height`: what it agreed on was withdrawn from
    /// the book, and the height is open to the claim that is true.
    pub(crate) fn reopen(&mut self, domain: &DomainKey, height: u64) {
        let key = RoundKey {
            domain: *domain,
            height,
        };
        if self
            .rounds
            .get(&key)
            .is_some_and(|round| matches!(round.state, RoundState::AgreedClaim { .. }))
        {
            self.rounds.remove(&key);
        }
    }

    /// Drop the rounds of a domain that still take votes: its policy changed,
    /// and answers gathered under one threshold are not counted under another.
    pub(super) fn restart_votes(&mut self, domain: &DomainKey) {
        self.rounds.retain(|key, round| {
            key.domain != *domain
                || matches!(
                    round.state,
                    RoundState::AgreedClaim { .. } | RoundState::Disputed
                )
        });
    }

    /// The round for `(domain, height)`, for the RPC surface.
    #[must_use]
    pub fn round_of(&self, domain: &DomainKey, height: u64) -> Option<&QuorumRound> {
        self.rounds.get(&RoundKey {
            domain: *domain,
            height,
        })
    }

    /// Every live or retained round of one domain, oldest external height
    /// first, for the RPC surface.
    #[must_use]
    pub fn rounds_of(&self, domain: &DomainKey) -> Vec<&QuorumRound> {
        self.rounds
            .iter()
            .filter(|(k, _)| k.domain == *domain)
            .map(|(_, r)| r)
            .collect()
    }
}

/// The most rounds one domain may have open at once.
///
/// Maps an adapter error to the answer kind the quorum counts: a refusal about
/// the *claim* participates, while a failure about the *prover or transport* does not.
pub(crate) const MAX_OPEN_ROUNDS_PER_DOMAIN: usize = 64;

/// Maximum `Open` rounds one prover may hold in a single domain before its own
/// solo rounds are recycled, preserving at least half the pool for peers.
const MAX_OPEN_ROUNDS_PER_PROVER: usize = MAX_OPEN_ROUNDS_PER_DOMAIN / 2;

/// Maximum distinct refused consensus substances retained per `(domain, height)`
/// round to bound state growth while blocking submitter-rotation churn.
const MAX_REFUSED_SUBSTANCES_PER_ROUND: usize = 64;

/// Whether an adapter refusal says nothing about a claim - the bytes could
/// not be read as evidence at all (wrong adapter, wrong version, malformed,
/// declaration mismatch). Such a refusal is the caller's problem and is not
/// a vote in anyone's quorum.
const fn is_not_a_vote(err: &AdapterError) -> bool {
    matches!(
        err,
        AdapterError::WrongAdapter { .. }
            | AdapterError::UnsupportedEvidenceVersion { .. }
            | AdapterError::Malformed { .. }
            | AdapterError::DeclarationMismatch { .. }
    )
}

const fn answer_of_error(err: &AdapterError) -> Answer {
    match err {
        // The adapter could not answer for a reason about itself. Counting
        // this as a participant would make "everybody is down" converge on
        // "everybody agrees", the failure mode the quorum docs name as the
        // worst one.
        AdapterError::Unavailable { .. } => Answer::Infrastructure,
        other => Answer::ConsensusRefusal(RefusalKind::of(other)),
    }
}

/// The first entry (arrival order) that carried the winning claim, with its
/// attestation. Arrival order is block order behind the chain actor, so the
/// representative is the same on every node.
fn find_attestation(entries: &[RoundEntry], claim: [u8; 32]) -> Option<Box<FinalityAttestation>> {
    use subtle::ConstantTimeEq;
    entries
        .iter()
        .find(|e| matches!(e.answer, Answer::Claim(c) if bool::from(c.ct_eq(&claim))))
        .and_then(|e| e.attestation.clone())
}

const fn state_name(state: &RoundState) -> &'static str {
    match state {
        RoundState::Open => "open",
        RoundState::AgreedClaim { .. } => "agreed-claim",
        RoundState::AgreedRefusal { .. } => "agreed-refusal",
        RoundState::Disputed => "disputed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_domain::external::quorum::{DisputeBehavior, LowParticipantsBehavior};
    use crate::cross_domain::external::spec::{AdapterId, SecurityBacking, TimeUnit};

    fn addr(b: u8) -> Address {
        Address([b; 32])
    }

    fn key() -> DomainKey {
        DomainKey::from_parts(&AdapterId::from_name("test"), "testnet")
    }

    fn policy(threshold: usize) -> QuorumPolicy {
        QuorumPolicy {
            agreement_threshold: threshold,
            max_participants: 8,
            dispute: DisputeBehavior::ReturnError,
            low_participants: LowParticipantsBehavior::ReturnError,
        }
    }

    fn evidence(submitter: u8, height: u64) -> RawConsensusEvidence {
        RawConsensusEvidence {
            adapter: AdapterId::from_name("test"),
            evidence_version: 1,
            network: "testnet".to_string(),
            payload: vec![submitter],
            declared_height: height,
            declared_root: [submitter; 32],
            submitter: addr(submitter),
        }
    }

    fn attestation(root: [u8; 32], height: u64) -> FinalityAttestation {
        FinalityAttestation {
            adapter: AdapterId::from_name("test"),
            domain: key(),
            height,
            state_root: root,
            attested_block_hash: None,
            attested_event_root: None,
            attested_tx_root: None,
            finalized_at: height,
            time_unit: TimeUnit::Height,
            security: SecurityBacking::None,
            evidence_digest: [9; 32],
            adapter_version: 1,
            evidence_version: 1,
        }
    }

    #[test]
    fn a_domain_without_a_policy_refuses_rounds_by_name() {
        let mut rounds = QuorumRounds::default();
        let verdict: Result<FinalityAttestation, AdapterError> = Ok(attestation([1; 32], 5));
        let err = rounds
            .submit(key(), &evidence(1, 5), &verdict, 100)
            .unwrap_err();
        assert_eq!(err, RoundError::NoQuorumPolicy);
    }

    #[test]
    fn agreement_at_the_threshold_closes_the_round_with_the_claim() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));
        let verdict = Ok(attestation([7; 32], 5));
        let first = rounds
            .submit(key(), &evidence(1, 5), &verdict, 100)
            .expect("first answer enters");
        assert!(
            matches!(first, RoundState::Open),
            "one of two is not quorum"
        );
        let second = rounds
            .submit(key(), &evidence(2, 5), &verdict, 100)
            .expect("second answer enters");
        match second {
            RoundState::AgreedClaim {
                claim,
                count,
                attestation: won,
            } => {
                assert_eq!(claim, attestation([7; 32], 5).claim_digest());
                assert_eq!(won.state_root, [7; 32]);
                assert_eq!(count, 2);
            }
            other => panic!("expected agreement, got {other:?}"),
        }
    }

    /// A refusal quorum closes a height only for as long as nothing verifies
    /// there, and it never takes back a claim that was given.
    #[test]
    fn refusals_neither_wipe_claims_nor_bar_what_verifies_later() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));
        let good = Ok(attestation([7; 32], 5));
        let bad = Err(AdapterError::Crypto {
            what: "forged certificate".into(),
        });
        let carry = |prover: u8, payload: u8| {
            let mut e = evidence(prover, 5);
            e.payload = vec![payload];
            e.declared_root = [payload; 32];
            e
        };
        rounds
            .submit(key(), &carry(1, 1), &good, 100)
            .expect("first claim");
        // More refused payloads than the list holds, the honest one first.
        for payload in 1..=(u8::try_from(MAX_REFUSED_SUBSTANCES_PER_ROUND).unwrap() + 3) {
            rounds
                .submit(key(), &carry(8, payload), &bad, 100)
                .expect("refusal");
            let state = rounds
                .submit(key(), &carry(9, payload), &bad, 100)
                .expect("refusal");
            assert!(matches!(state, RoundState::AgreedRefusal { .. }));
        }
        let round = rounds.round_of(&key(), 5).expect("round");
        assert_eq!(
            round.refused_substances.len(),
            MAX_REFUSED_SUBSTANCES_PER_ROUND
        );
        assert_eq!(round.entries.len(), 3, "the claim and the two refusals");
        // The bytes refused last verify now: the second claim decides.
        let last = round.entries.last().expect("entry").substance_digest;
        let again = carry(
            2,
            u8::try_from(MAX_REFUSED_SUBSTANCES_PER_ROUND).unwrap() + 3,
        );
        assert_eq!(again.substance_digest(), last);
        assert!(matches!(
            rounds.submit(key(), &carry(3, 67), &bad, 101),
            Err(RoundError::RoundClosed { .. })
        ));
        let state = rounds.submit(key(), &again, &good, 101).expect("claim");
        assert!(matches!(state, RoundState::AgreedClaim { count: 2, .. }));
    }

    #[test]
    fn one_prover_cannot_vote_twice() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));
        let verdict = Ok(attestation([7; 32], 5));
        rounds
            .submit(key(), &evidence(1, 5), &verdict, 100)
            .expect("first");
        let err = rounds
            .submit(key(), &evidence(1, 5), &verdict, 100)
            .unwrap_err();
        assert_eq!(err, RoundError::DuplicateAnswer);
    }

    #[test]
    fn a_decided_round_takes_no_late_votes() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));
        let verdict = Ok(attestation([7; 32], 5));
        rounds
            .submit(key(), &evidence(1, 5), &verdict, 100)
            .unwrap();
        rounds
            .submit(key(), &evidence(2, 5), &verdict, 100)
            .unwrap();
        let err = rounds
            .submit(key(), &evidence(3, 5), &verdict, 100)
            .unwrap_err();
        assert!(matches!(err, RoundError::RoundClosed { .. }));
    }

    #[test]
    fn an_assailable_lead_keeps_the_round_open() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(
            key(),
            QuorumPolicy {
                agreement_threshold: 3,
                max_participants: 8,
                dispute: DisputeBehavior::ReturnError,
                low_participants: LowParticipantsBehavior::ReturnError,
            },
        );
        let a = Ok(attestation([1; 32], 5));
        let b = Ok(attestation([2; 32], 5));
        rounds.submit(key(), &evidence(1, 5), &a, 100).unwrap();
        rounds.submit(key(), &evidence(2, 5), &a, 100).unwrap();
        rounds.submit(key(), &evidence(3, 5), &b, 100).unwrap();
        // 2 vs 1 under threshold 3: nobody reached quorum and the round is
        // not full, so it stays open rather than declaring anything.
        let state = rounds.round_of(&key(), 5).unwrap().state.clone();
        assert!(matches!(state, RoundState::Open));
    }

    /// Refusals take no seat a claim needs: two refusals ahead of four
    /// claims still leave a five-seat round to the claims, and the claims
    /// agree.
    #[test]
    fn refusals_ahead_of_the_claims_do_not_fill_the_round() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(
            key(),
            QuorumPolicy {
                agreement_threshold: 3,
                max_participants: 5,
                dispute: DisputeBehavior::ReturnError,
                low_participants: LowParticipantsBehavior::ReturnError,
            },
        );
        let refused: Result<FinalityAttestation, AdapterError> = Err(AdapterError::ConsensusRule {
            rule: "signature does not verify".into(),
        });
        rounds
            .submit(key(), &evidence(1, 5), &refused, 100)
            .unwrap();
        rounds
            .submit(key(), &evidence(2, 5), &refused, 100)
            .unwrap();
        let a = Ok(attestation([1; 32], 5));
        for prover in 3..=4 {
            let state = rounds.submit(key(), &evidence(prover, 5), &a, 100).unwrap();
            assert!(matches!(state, RoundState::Open), "{state:?}");
        }
        let state = rounds.submit(key(), &evidence(5, 5), &a, 100).unwrap();
        assert!(
            matches!(state, RoundState::AgreedClaim { count: 3, .. }),
            "{state:?}"
        );
    }

    #[test]
    fn a_full_round_that_split_is_a_dispute_not_a_choice() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(
            key(),
            QuorumPolicy {
                agreement_threshold: 3,
                max_participants: 4,
                dispute: DisputeBehavior::ReturnError,
                low_participants: LowParticipantsBehavior::ReturnError,
            },
        );
        let a = Ok(attestation([1; 32], 5));
        let b = Ok(attestation([2; 32], 5));
        rounds.submit(key(), &evidence(1, 5), &a, 100).unwrap();
        rounds.submit(key(), &evidence(2, 5), &a, 100).unwrap();
        rounds.submit(key(), &evidence(3, 5), &b, 100).unwrap();
        // 2 vs 1 with one seat left: group `a` can still reach 3, so the
        // round waits.
        let mid = rounds.round_of(&key(), 5).unwrap().state.clone();
        assert!(matches!(mid, RoundState::Open), "one seat can still decide");
        rounds.submit(key(), &evidence(4, 5), &b, 100).unwrap();
        // 2 vs 2, no seats left, threshold 3: nobody can reach it. That is
        // a dispute, and picking a side would be a choice the evidence did
        // not support.
        let state = rounds.round_of(&key(), 5).unwrap().state.clone();
        assert!(
            matches!(state, RoundState::Disputed),
            "expected dispute, got {state:?}"
        );
    }

    #[test]
    fn matching_refusals_close_the_round_as_negative_knowledge() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));
        let refusal: Result<FinalityAttestation, AdapterError> = Err(AdapterError::ConsensusRule {
            rule: "bad".to_string(),
        });
        rounds
            .submit(key(), &evidence(1, 5), &refusal, 100)
            .unwrap();
        let state = rounds
            .submit(key(), &evidence(2, 5), &refusal, 100)
            .unwrap();
        match state {
            RoundState::AgreedRefusal { kind, count } => {
                assert_eq!(kind, RefusalKind::ConsensusRule);
                assert_eq!(count, 2);
            }
            other => panic!("expected agreed refusal, got {other:?}"),
        }
    }

    #[test]
    fn infrastructure_failures_never_count_as_participants() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(1));
        let down: Result<FinalityAttestation, AdapterError> = Err(AdapterError::Unavailable {
            reason: "no verifier installed".to_string(),
        });
        let state = rounds.submit(key(), &evidence(1, 5), &down, 100).unwrap();
        // Threshold 1, one answer - but it was infrastructure, so the round
        // must NOT decide. "Everybody is down" must never read as agreement.
        assert!(matches!(state, RoundState::Open));
    }

    #[test]
    fn the_policy_bound_is_the_memory_bound() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(
            key(),
            QuorumPolicy {
                agreement_threshold: 99,
                max_participants: 2,
                dispute: DisputeBehavior::ReturnError,
                low_participants: LowParticipantsBehavior::ReturnError,
            },
        );
        let a = Ok(attestation([1; 32], 5));
        let b = Ok(attestation([2; 32], 5));
        let c = Ok(attestation([3; 32], 5));
        rounds.submit(key(), &evidence(1, 5), &a, 100).unwrap();
        rounds.submit(key(), &evidence(2, 5), &b, 100).unwrap();
        let err = rounds.submit(key(), &evidence(3, 5), &c, 100).unwrap_err();
        assert_eq!(err, RoundError::RoundFull { max: 2 });
    }

    #[test]
    fn sweeping_removes_only_rounds_past_retention() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));
        let verdict = Ok(attestation([7; 32], 5));
        rounds
            .submit(key(), &evidence(1, 5), &verdict, 100)
            .unwrap();
        rounds
            .submit(key(), &evidence(2, 9), &verdict, 200)
            .unwrap();
        rounds.sweep(100 + ROUND_RETENTION_BLOCKS + 1);
        assert!(rounds.round_of(&key(), 5).is_none(), "old round swept");
        assert!(rounds.round_of(&key(), 9).is_some(), "young round kept");
    }

    #[test]
    fn progress_reports_standings_and_inevitability_honestly() {
        let mut rounds = QuorumRounds::default();
        let pol = QuorumPolicy {
            agreement_threshold: 2,
            max_participants: 3,
            dispute: DisputeBehavior::ReturnError,
            low_participants: LowParticipantsBehavior::ReturnError,
        };
        rounds.set_policy(key(), pol);
        let a = Ok(attestation([1; 32], 5));
        rounds.submit(key(), &evidence(1, 5), &a, 100).unwrap();
        let round = rounds.round_of(&key(), 5).expect("round").clone();
        let progress = round.progress(&pol);
        assert!(!progress.decided, "one of two is not a decision");
        assert!(
            !progress.lead_unassailable,
            "one answer with two seats left can still be rivalled"
        );
        assert_eq!(progress.remaining_seats, 2);
        assert_eq!(progress.standings.len(), 1);
        assert_eq!(progress.standings[0].count, 1);

        rounds.submit(key(), &evidence(2, 5), &a, 100).unwrap();
        let round = rounds.round_of(&key(), 5).expect("round").clone();
        let progress = round.progress(&pol);
        assert!(progress.decided, "two matching answers at threshold 2");
        // Leader holds 2; the one remaining seat could at best form a rival
        // of 1, which falls strictly short. The outcome is inevitable.
        assert!(progress.lead_unassailable);
        assert_eq!(progress.remaining_seats, 1);
    }

    #[test]
    fn progress_counts_infrastructure_failures_apart_from_participants() {
        let mut rounds = QuorumRounds::default();
        let pol = QuorumPolicy {
            agreement_threshold: 2,
            max_participants: 4,
            dispute: DisputeBehavior::ReturnError,
            low_participants: LowParticipantsBehavior::ReturnError,
        };
        rounds.set_policy(key(), pol);
        let down: Result<FinalityAttestation, AdapterError> = Err(AdapterError::Unavailable {
            reason: "verifier missing".to_string(),
        });
        rounds.submit(key(), &evidence(1, 5), &down, 100).unwrap();
        let round = rounds.round_of(&key(), 5).expect("round").clone();
        let progress = round.progress(&pol);
        assert_eq!(progress.infrastructure_failures, 1);
        assert!(progress.standings.is_empty(), "a timeout is not a standing");
        assert!(!progress.decided);
    }

    #[test]
    fn rounds_of_lists_a_domains_rounds_in_height_order() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));
        let verdict = Ok(attestation([7; 32], 0));
        rounds
            .submit(key(), &evidence(1, 9), &verdict, 100)
            .unwrap();
        rounds
            .submit(key(), &evidence(1, 5), &verdict, 100)
            .unwrap();
        let listed: Vec<u64> = rounds.rounds_of(&key()).iter().map(|r| r.height).collect();
        assert_eq!(listed, vec![5, 9], "BTreeMap order is height order");
    }
    /// Unreadable bytes are not votes and open no round;
    /// an `AgreedRefusal` censors only the bytes it actually answered.
    #[test]
    fn garbage_bytes_never_vote_and_a_refusal_only_closes_its_own_bytes() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));
        let garbage: Result<FinalityAttestation, AdapterError> = Err(AdapterError::Malformed {
            offset: 0,
            reason: "one byte".to_string(),
        });
        let err = rounds
            .submit(key(), &evidence(1, 5), &garbage, 100)
            .unwrap_err();
        assert!(
            matches!(err, RoundError::NotAVote { .. }),
            "unreadable bytes must not vote, got: {err:?}"
        );
        assert!(
            rounds.round_of(&key(), 5).is_none(),
            "no round may be opened by bytes that are not evidence"
        );
        // Two real refusals of the SAME evidence close the round over those
        // bytes (threshold 2)...
        let refusal: Result<FinalityAttestation, AdapterError> = Err(AdapterError::ConsensusRule {
            rule: "nope".to_string(),
        });
        let a = rounds
            .submit(key(), &evidence(1, 5), &refusal, 100)
            .unwrap();
        assert!(matches!(a, RoundState::Open));
        let b = rounds
            .submit(key(), &evidence(2, 5), &refusal, 100)
            .unwrap();
        assert!(matches!(b, RoundState::AgreedRefusal { .. }));
        // ... but DIFFERENT bytes at the same height are a new question and
        // open a fresh round instead of being censored by the refusal.
        let fresh: Result<FinalityAttestation, AdapterError> = Err(AdapterError::ConsensusRule {
            rule: "different bytes".to_string(),
        });
        let mut other = evidence(3, 5);
        other.payload.push(0xFF);
        let state = rounds
            .submit(key(), &other, &fresh, 100)
            .expect("new bytes open a new round after a refusal");
        assert!(matches!(state, RoundState::Open));
    }

    #[test]
    fn decided_rounds_release_the_per_domain_open_round_cap() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(1));
        for h in 1..=(MAX_OPEN_ROUNDS_PER_DOMAIN as u64 + 10) {
            let att = Ok(attestation([0xAB; 32], h));
            let state = rounds
                .submit(key(), &evidence(1, h), &att, 100)
                .unwrap_or_else(|e| panic!("decided height {h} must not trip open cap: {e:?}"));
            assert!(matches!(state, RoundState::AgreedClaim { .. }));
        }
    }

    #[test]
    fn squatter_evicts_only_its_own_open_rounds_and_preserves_peer_votes() {
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), policy(2));

        // Honest prover 1 opens height 5 and collects 1 of 2 needed votes.
        let honest_att = Ok(attestation([0x11; 32], 5));
        let initial = rounds
            .submit(key(), &evidence(1, 5), &honest_att, 10)
            .expect("honest round opens");
        assert!(matches!(initial, RoundState::Open));

        // Competing prover 99 floods more than MAX_OPEN_ROUNDS_PER_DOMAIN open rounds.
        let refusal: Result<FinalityAttestation, AdapterError> = Err(AdapterError::ConsensusRule {
            rule: "squat".to_string(),
        });
        for h in 1_000..(1_000 + MAX_OPEN_ROUNDS_PER_DOMAIN as u64 + 20) {
            let state = rounds
                .submit(key(), &evidence(99, h), &refusal, 20 + h)
                .expect("squatter recycles its own oldest solo open round");
            assert!(matches!(state, RoundState::Open));
        }

        // Honest prover 1's in-progress vote at height 5 is untouched, so
        // honest prover 2 immediately completes quorum on height 5.
        let kept = rounds
            .round_of(&key(), 5)
            .expect("honest round at height 5 must never be evicted by another prover");
        assert_eq!(kept.entries.len(), 1);
        assert_eq!(kept.entries[0].prover, Address::from([1u8; 32]));

        let finalized = rounds
            .submit(key(), &evidence(2, 5), &honest_att, 2_000)
            .expect("second honest prover completes quorum");
        assert!(matches!(
            finalized,
            RoundState::AgreedClaim { count: 2, .. }
        ));
    }

    #[test]
    fn subroot_divergence_splits_quorum_claim_and_submitter_rotation_keeps_refusal_closed() {
        // Part 1: identical state_root with distinct attested_event_root must NOT
        // collapse into a single AgreedClaim.
        let mut rounds = QuorumRounds::default();
        rounds.set_policy(key(), QuorumPolicy::strict(2, 3));
        let ev1 = evidence(1, 77);
        let ev2 = evidence(2, 77);
        let ev3 = evidence(3, 77);
        let mut att_a = attestation([0x44; 32], 77);
        att_a.attested_event_root = Some([0xA1; 32]);
        att_a.attested_tx_root = Some([0xB1; 32]);
        att_a.attested_block_hash = Some([0xC1; 32]);

        let mut att_b = att_a.clone();
        att_b.attested_event_root = Some([0xA2; 32]);
        assert_ne!(att_a.claim_digest(), att_b.claim_digest());
        assert!(!att_a.commits_same_roots(&att_b));

        let s1 = rounds.submit(key(), &ev1, &Ok(att_a.clone()), 10).unwrap();
        assert!(matches!(s1, RoundState::Open));
        let s2 = rounds.submit(key(), &ev2, &Ok(att_b), 10).unwrap();
        assert!(
            matches!(s2, RoundState::Open),
            "divergent event_root must not form a 2-of-3 quorum"
        );
        let s3 = rounds.submit(key(), &ev3, &Ok(att_a.clone()), 10).unwrap();
        match s3 {
            RoundState::AgreedClaim {
                claim,
                attestation,
                count,
            } => {
                assert_eq!(count, 2);
                assert_eq!(claim, att_a.claim_digest());
                assert_eq!(attestation.attested_event_root, Some([0xA1; 32]));
            }
            other => panic!("expected honest sub-root claim to win 2-of-3, got {other:?}"),
        }

        // Part 2: rotating submitters on identical refused payload bytes cannot
        // reopen AgreedRefusal, whereas genuinely distinct payload bytes can.
        let mut ref_rounds = QuorumRounds::default();
        ref_rounds.set_policy(key(), QuorumPolicy::strict(2, 3));
        let bad_err = Err(AdapterError::Crypto {
            what: "forged certificate".into(),
        });
        let ref_ev1 = evidence(10, 88);
        let mut ref_ev2 = ref_ev1.clone();
        ref_ev2.submitter = addr(11);
        let r1 = ref_rounds.submit(key(), &ref_ev1, &bad_err, 20).unwrap();
        assert!(matches!(r1, RoundState::Open));
        let r2 = ref_rounds.submit(key(), &ref_ev2, &bad_err, 20).unwrap();
        assert!(matches!(r2, RoundState::AgreedRefusal { count: 2, .. }));

        // Submitter 12 rotates the address on identical payload + declared fields -> refused.
        let mut rotated = ref_ev1.clone();
        rotated.submitter = addr(12);
        let replay = ref_rounds.submit(key(), &rotated, &bad_err, 21);
        assert!(matches!(replay, Err(RoundError::RoundClosed { .. })));

        // Submitter 12 carries genuinely distinct consensus payload -> reopens.
        let mut fresh = rotated;
        fresh.payload = vec![0x99, 0x88, 0x77];
        let reopened = ref_rounds
            .submit(key(), &fresh, &Ok(attestation([0x55; 32], 88)), 22)
            .unwrap();
        assert!(matches!(reopened, RoundState::Open));
    }
}
