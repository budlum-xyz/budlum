//! The proving backend: what produces and checks the proof of a frame.

use std::sync::{Arc, Mutex};

use budlum_bpqs::lms::LmsHeight;
use zeroize::Zeroizing;

use super::agg_key::AggregatorKey;
use super::frame::{ClaimFrame, FrameError};
use super::object::ObjectError;
use super::pool::PoolItem;
use crate::core::address::Address;
use crate::domain::types::DomainId;

/// What a tick is proven for, and the aggregator key that attests it.
///
/// The key is stateful (every LMS leaf signs once), so every clone of a
/// context shares the one key.
#[derive(Clone)]
pub struct TickCtx {
    /// The domain of the claims.
    pub domain: DomainId,
    /// The aggregator that proves the tick and earns its share.
    pub aggregator: Address,
    key: Arc<Mutex<AggregatorKey>>,
}

impl PartialEq for TickCtx {
    fn eq(&self, other: &Self) -> bool {
        self.domain == other.domain && self.aggregator == other.aggregator
    }
}

impl Eq for TickCtx {}

impl std::fmt::Debug for TickCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TickCtx")
            .field("domain", &self.domain)
            .field("aggregator", &self.aggregator)
            .finish_non_exhaustive()
    }
}

impl TickCtx {
    /// The context of `key` on `domain`; the aggregator is the key's address.
    #[must_use]
    pub fn new(domain: DomainId, key: AggregatorKey) -> Self {
        Self {
            domain,
            aggregator: key.address(),
            key: Arc::new(Mutex::new(key)),
        }
    }

    /// The context of the key `seed` derives at `height`, no leaf spent.
    #[must_use]
    pub fn from_seed(domain: DomainId, seed: &Zeroizing<[u8; 32]>, height: LmsHeight) -> Self {
        Self::new(domain, AggregatorKey::new(seed, height))
    }

    /// Run `f` with the aggregator key.
    ///
    /// # Errors
    ///
    /// [`AggError::InvalidSegmentAttestation`] when the key is unusable
    /// because a signer panicked while holding it.
    pub fn with_key<R>(&self, f: impl FnOnce(&mut AggregatorKey) -> R) -> Result<R, AggError> {
        let mut key = self
            .key
            .lock()
            .map_err(|_| AggError::InvalidSegmentAttestation(0))?;
        Ok(f(&mut key))
    }
}

/// Why a backend refused to prove or to accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggError {
    /// The frame breaks a structure rule.
    Frame(FrameError),
    /// An object does not stand for its claim.
    Object(ObjectError),
    /// An item belongs to another domain than the tick.
    WrongDomain,
    /// The payload of an item is gone: it was proven before.
    PayloadPruned,
    /// The proof bytes are malformed.
    MalformedProof,
    /// The proof was made under another parameter set.
    WrongParameterSet,
    /// The proof does not cover the claims of the frame.
    ProofMismatch,
    /// A segment's aggregator attestation is missing, malformed, or does not
    /// bind its `tick_pi` to `segment.aggregator`.
    InvalidSegmentAttestation(usize),
    /// A segment's aggregator is not an active, unslashed, unjailed validator
    /// holding at least its required bond floor.
    UnauthorizedSegmentAggregator(usize),
    /// This build has no backend that could prove or check a frame.
    Unavailable,
}

impl std::fmt::Display for AggError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame(e) => write!(f, "frame: {e}"),
            Self::Object(e) => write!(f, "object: {e}"),
            Self::WrongDomain => write!(f, "an item belongs to another domain"),
            Self::PayloadPruned => write!(f, "the payload of an item was pruned"),
            Self::MalformedProof => write!(f, "the proof bytes are malformed"),
            Self::WrongParameterSet => write!(f, "the proof belongs to another parameter set"),
            Self::ProofMismatch => write!(f, "the proof does not cover the claims"),
            Self::InvalidSegmentAttestation(at) => {
                write!(f, "invalid aggregator attestation on segment {at}")
            }
            Self::UnauthorizedSegmentAggregator(at) => {
                write!(f, "unbonded or unauthorized aggregator on segment {at}")
            }
            Self::Unavailable => write!(f, "this build has no aggregation backend"),
        }
    }
}

impl std::error::Error for AggError {}

impl From<FrameError> for AggError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<ObjectError> for AggError {
    fn from(e: ObjectError) -> Self {
        Self::Object(e)
    }
}

/// A proving backend.
pub trait AggBackend {
    /// Prove one tick: the frame over the claims of `items`, sorted by digest.
    ///
    /// # Errors
    ///
    /// [`AggError`] when an item cannot be proven.
    fn prove_tick(&self, ctx: &TickCtx, items: &[PoolItem]) -> Result<ClaimFrame, AggError>;

    /// The proof of the merge of two verified frames.
    ///
    /// # Errors
    ///
    /// [`AggError`] when a proof cannot be merged.
    fn prove_merge(&self, left: &ClaimFrame, right: &ClaimFrame) -> Result<Vec<u8>, AggError>;

    /// Check the frame: its structure and its proof against the public input
    /// its segments and shape fold to.
    ///
    /// # Errors
    ///
    /// [`AggError`] when the frame is not valid.
    fn verify(&self, frame: &ClaimFrame, domain: DomainId) -> Result<(), AggError>;

    /// Whether block validation must require every `segment.aggregator` to hold
    /// an active, unslashed, unjailed validator bond (`true` for attestation-
    /// backed fold proofs such as `StarkBackend`, `false` for backends that
    /// re-verify every raw leaf witness inline).
    fn requires_bonded_aggregators(&self) -> bool {
        false
    }
}
