//! Following a chain from a node, without running one.
//!
//! A client holds an [`LdfTrust`] and wants a checkpoint: usually the one a
//! `bud_getModuleProof` answer names, to read the chain's state at it. The
//! sets that certified it can be many epochs past the ones the client trusts.
//! [`LdfFollower`] says which proof to fetch next and checks each answer, so
//! a wallet, a browser page, a phone and a gateway walk the chain the same
//! way and only do the fetching themselves:
//!
//! 1. the checkpoint itself: a client that is up to date needs nothing else;
//! 2. the deep locks ahead of the client's anchor, one per interval, each
//!    bridged by the committee before it: the short way after an absence;
//! 3. the checkpoints that hand over the lane sets, one per epoch, where no
//!    deep lock helps.
//!
//! A step that verifies stays: whatever happens later, [`LdfFollower::trust`]
//! is a trust to store. No answer can move it anywhere the lanes the client
//! already trusts did not sign.

use crate::ldf::{
    adopt_deep_lock, follow_checkpoint, follow_deep_lock, LdfCheckpointProof, LdfTrust,
    LdfVerifyError, VerifiedLdfCheckpoint,
};

/// Deep locks in a row a client asks for in vain before it walks the epochs:
/// a deep lock whose checkpoint was never certified has no record, and the
/// next one names the one before it.
const DEEP_LOCK_MISSES: u8 = 3;

/// The proof to fetch next, as the RPC call that answers it. Both methods
/// take the one number.
/// exposed for: callers of [`LdfFollower::request`], which returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LdfRequest {
    /// `bud_getLdfCheckpointProof` or `bud_getLdfRotationProof`.
    pub method: &'static str,
    /// The checkpoint height, or the height after which to look.
    pub height: u64,
}

/// What the follower waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The checkpoint the caller wants.
    Target,
    /// The deep lock at this height, after this many asked for in vain.
    Bridge(u64, u8),
    /// The next checkpoint that hands over the lane sets.
    Rotation,
    /// The deep lock at this height, certified by sets the client reached,
    /// as its new anchor. The walk goes on after it, or is over.
    Anchor(u64, bool),
    /// Nothing.
    Done,
}

/// What the walk took from an answer ([`LdfFollower::taken`]).
/// exposed for: clients that keep their answers for somebody else to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LdfTaken {
    /// Nothing: no proof, or a deep lock that does not lead on and is passed
    /// over. The walk goes on without it.
    Nothing,
    /// The certified checkpoint, with the rotation it carries.
    Checkpoint,
    /// A deep lock certified by sets the client reached, as its new anchor.
    /// The deep lock before it is the node's word until the next one is
    /// bridged from here.
    Anchor,
    /// The next deep lock, bridged by the committee of the one before it.
    DeepLock,
}

impl LdfTaken {
    /// `proof` without the parts the walk did not check: `None` when it took
    /// nothing from it. A walk over what is left takes the same steps.
    #[must_use]
    pub fn of(self, mut proof: LdfCheckpointProof) -> Option<LdfCheckpointProof> {
        proof.disabled_schemes.clear();
        match self {
            Self::Nothing => return None,
            Self::Checkpoint => proof.deep_lock = None,
            Self::Anchor => {
                if let Some(deep) = &mut proof.deep_lock {
                    deep.bridge.clear();
                }
            }
            Self::DeepLock => {}
        }
        Some(proof)
    }
}

/// One walk from a trust to a checkpoint.
#[derive(Debug, Clone)]
pub struct LdfFollower {
    trust: LdfTrust,
    height: u64,
    target: Option<LdfCheckpointProof>,
    verified: Option<VerifiedLdfCheckpoint>,
    step: Step,
    taken: LdfTaken,
}

impl LdfFollower {
    /// Follow the chain from `trust` to the checkpoint at `height`.
    #[must_use]
    pub const fn new(trust: LdfTrust, height: u64) -> Self {
        Self {
            trust,
            height,
            target: None,
            verified: None,
            step: Step::Target,
            taken: LdfTaken::Nothing,
        }
    }

    /// The proof to fetch next; `None` when the walk is over.
    #[must_use]
    pub const fn request(&self) -> Option<LdfRequest> {
        let (method, height) = match self.step {
            Step::Target => ("bud_getLdfCheckpointProof", self.height),
            Step::Bridge(height, _) | Step::Anchor(height, _) => {
                ("bud_getLdfCheckpointProof", height)
            }
            Step::Rotation => ("bud_getLdfRotationProof", self.trust.verified_height),
            Step::Done => return None,
        };
        Some(LdfRequest { method, height })
    }

    /// The trust the client reached.
    #[must_use]
    pub const fn trust(&self) -> &LdfTrust {
        &self.trust
    }

    /// The checkpoint the caller wanted, once it verified.
    #[must_use]
    pub const fn verified(&self) -> Option<&VerifiedLdfCheckpoint> {
        self.verified.as_ref()
    }

    /// What the walk took from the last answer.
    #[must_use]
    pub const fn taken(&self) -> LdfTaken {
        self.taken
    }

    /// Take the answer to [`Self::request`]: the proof, or `None` when the
    /// node had none (a `null` or an error).
    ///
    /// # Errors
    ///
    /// The checkpoint cannot be reached from the trust with what this node
    /// serves: a proof that does not verify, or
    /// [`LdfVerifyError::Unreachable`] when it has none that leads on. The
    /// walk is over; another node can be asked from [`Self::trust`].
    pub fn answer(&mut self, proof: Option<&LdfCheckpointProof>) -> Result<(), LdfVerifyError> {
        let step = self.step;
        self.step = Step::Done;
        self.taken = LdfTaken::Nothing;
        self.step = match (step, proof) {
            (Step::Done, _) => Step::Done,
            (Step::Target, Some(proof)) if proof.certificate.subject.height == self.height => {
                self.target = Some(proof.clone());
                self.taken = LdfTaken::Checkpoint;
                self.settle(Step::Bridge(self.next_deep_lock(self.trust.height), 0))?
            }
            (Step::Bridge(height, misses), proof) => {
                let next = proof
                    .filter(|proof| proof.certificate.subject.height == height)
                    .and_then(|proof| follow_deep_lock(&self.trust, proof).ok());
                if let Some(next) = next {
                    self.trust = next;
                    self.taken = LdfTaken::DeepLock;
                    self.settle(Step::Bridge(self.next_deep_lock(height), 0))?
                } else {
                    self.walk(Step::Bridge(
                        self.next_deep_lock(height),
                        misses.saturating_add(1),
                    ))
                }
            }
            (Step::Rotation, Some(proof)) => {
                let before = self.trust.verified_height;
                let (next, _) = follow_checkpoint(&self.trust, proof)?;
                if next.verified_height <= before {
                    return Err(LdfVerifyError::NotForward);
                }
                self.trust = next;
                self.taken = LdfTaken::Checkpoint;
                let onward = self
                    .reachable_anchor()
                    .map_or(Step::Rotation, |height| Step::Anchor(height, true));
                self.settle(onward)?
            }
            (Step::Anchor(height, onward), proof) => {
                let next = proof
                    .filter(|proof| proof.certificate.subject.height == height)
                    .and_then(|proof| adopt_deep_lock(&self.trust, proof).ok());
                let anchored = next.is_some();
                if let Some(next) = next {
                    self.trust = next;
                    self.taken = LdfTaken::Anchor;
                }
                match (onward, anchored) {
                    (false, _) => Step::Done,
                    (true, true) => self.walk(Step::Bridge(self.next_deep_lock(height), 0)),
                    (true, false) => Step::Rotation,
                }
            }
            (Step::Target | Step::Rotation, _) => return Err(LdfVerifyError::Unreachable),
        };
        Ok(())
    }

    /// The deep lock height after `height`.
    const fn next_deep_lock(&self, height: u64) -> u64 {
        height.saturating_add(self.trust.deep_lock_interval)
    }

    /// `step`, unless it asks for a deep lock that cannot help: one above the
    /// checkpoint, one before the client has an anchor to bridge from, or one
    /// more after too many in vain.
    const fn walk(&self, step: Step) -> Step {
        match step {
            Step::Bridge(height, misses)
                if self.trust.deep_lock.is_none()
                    || self.trust.deep_lock_interval == 0
                    || height > self.height
                    || misses >= DEEP_LOCK_MISSES =>
            {
                Step::Rotation
            }
            step => step,
        }
    }

    /// The newest deep lock height the client is past, when the sets in force
    /// can have certified it and it is not the anchor yet.
    fn reachable_anchor(&self) -> Option<u64> {
        let trust = &self.trust;
        let height = trust.verified_height
            - trust
                .verified_height
                .checked_rem(trust.deep_lock_interval)?;
        let reached = trust.current_sets.map_or(0, |sets| sets.checkpoint);
        (height > trust.height && height > reached).then_some(height)
    }

    /// Check the checkpoint the caller wants with the sets reached so far:
    /// the walk is over when it verifies, and goes on with `onward` when the
    /// sets that certified it are still ahead.
    fn settle(&mut self, onward: Step) -> Result<Step, LdfVerifyError> {
        let Some(target) = &self.target else {
            return Err(LdfVerifyError::Unreachable);
        };
        match follow_checkpoint(&self.trust, target) {
            Ok((next, verified)) => {
                self.trust = next;
                self.verified = Some(verified);
                Ok(self
                    .reachable_anchor()
                    .map_or(Step::Done, |height| Step::Anchor(height, false)))
            }
            Err(LdfVerifyError::SetsNotTrusted) => Ok(self.walk(onward)),
            Err(refused) => Err(refused),
        }
    }
}
