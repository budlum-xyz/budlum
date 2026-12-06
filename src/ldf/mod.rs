//! Locked dual finality (LDF).
//!
//! Two native lanes finalise each checkpoint together:
//!
//! - the signing lane (proof of stake): BLS for speed and BPQS-2
//!   (SHAKE-256) for post-quantum votes, carried as 32-byte commitments
//!   with openings on the witness channel;
//! - the work lane: a bonded committee whose leader runs the delay ladder
//!   (SHA-256) over each block and signs a block lock with LMS (SHA-256),
//!   and whose members attest each checkpoint.
//!
//! A checkpoint is final only when both lanes reach `floor(2N/3) + 1` of
//! their own set (S1); each lane signs the other's state (S2); there is
//! never single-lane finality (S9). Echo domains raise the grade of a
//! checkpoint but never replace either lane.
//!
//! WIRING: called from `src/chain/blockchain.rs` (block lock checks, the
//! certificate, deep locks), `src/core/global_header.rs` (header fields)
//! and `src/governance/` (lane parameters).

pub mod attest;
pub mod cert;
pub mod commit_tree;
pub mod deep_lock;
pub mod evidence_mode;
pub mod fork_choice;
pub mod grade;
pub(crate) mod hash;
pub mod keys;
pub mod lock;
pub mod params;
pub mod policy;
pub mod sidecar;
pub mod slashing;
pub mod vote;
pub mod witness;
pub mod work_lane;

#[cfg(test)]
pub(crate) mod tests;

use core::fmt;

/// Why an LDF check refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LdfError {
    /// A block-lock rule failed.
    Lock(&'static str),
    /// The delay ladder did not verify.
    Ladder(crate::consensus::poh::LadderError),
    /// An LMS signature or counter check failed.
    Lms(crate::crypto::lms::LmsError),
    /// A BPQS-2 signature or leaf-map check failed.
    Bpqs(budlum_bpqs::Error),
    /// Two items are not slashing evidence.
    NotEvidence(&'static str),
    /// A vote check failed.
    Vote(&'static str),
    /// A certificate check failed.
    Cert(&'static str),
    /// An evidence-mode transition was refused.
    Mode(&'static str),
    /// A deep-lock or bridge check failed.
    DeepLock(&'static str),
    /// A lane membership rule was broken.
    Lane(&'static str),
    /// A consensus key rule was broken.
    Keys(&'static str),
    /// A lane parameter change was refused.
    Param(params::ParamError),
}

impl fmt::Display for LdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lock(why) => write!(f, "block lock: {why}"),
            Self::Ladder(e) => write!(f, "delay ladder: {e}"),
            Self::Lms(e) => write!(f, "LMS: {e}"),
            Self::Bpqs(e) => write!(f, "BPQS-2: {e}"),
            Self::NotEvidence(why) => write!(f, "not evidence: {why}"),
            Self::Vote(why) => write!(f, "vote: {why}"),
            Self::Cert(why) => write!(f, "LDF certificate: {why}"),
            Self::Mode(why) => write!(f, "evidence mode: {why}"),
            Self::DeepLock(why) => write!(f, "deep lock: {why}"),
            Self::Lane(why) => write!(f, "lane: {why}"),
            Self::Keys(why) => write!(f, "consensus key: {why}"),
            Self::Param(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LdfError {}

impl From<params::ParamError> for LdfError {
    fn from(e: params::ParamError) -> Self {
        Self::Param(e)
    }
}
