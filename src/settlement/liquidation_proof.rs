//! `ProofCarryingLiquidation`: oracle-free AMM/TWAP state-root-proven
//! cross-domain liquidation engine and wallet quote-deviation reference.
//!
//! This module implements a liquidation mechanism that does not depend on
//! any external price oracle. Instead, it uses a Time-Weighted Average Price
//! (TWAP) computed from state-root-verified AMM reserves, proven via a
//! carrying proof that the reserves were correctly extracted from the
//! canonical state root.
//!
//! The key security properties:
//!
//! 1. **Oracle-free pricing**: price is derived from on-chain AMM reserves
//!    (`x * y = k` constant product), TWAP'd over `MIN_TWAP_EPOCHS` to
//!    resist single-block manipulation.
//! 2. **State-root provenance**: the AMM reserves used for pricing carry a
//!    Merkle proof that they exist in the canonical state root. No oracle
//!    can lie about reserves it cannot prove.
//! 3. **Collateral seize bounds**: when a position is liquidated, the
//!    seized collateral is computed as `debt * (1 + LIQUIDATION_PENALTY_BPS)`
//!    converted through the TWAP price, clamped to the position's available
//!    collateral. Over-seizing is impossible.
//! 4. **Deterministic**: same inputs always produce the same liquidation
//!    outcome. No randomness, no external state reads.
//!
//! WIRING: `bud` compares a quote with the proven TWAP through
//! `evaluate_quote_against_proven_twap`. The liquidation half is library code:
//! no transaction reaches it, because no lending position lives in the state.

use serde::{Deserialize, Serialize};

use crate::domain::types::Hash32;

/// Minimum TWAP observation epochs. Prevents single-block manipulation
/// by requiring at least 3 distinct observations.
pub(crate) const MIN_TWAP_EPOCHS: u64 = 3;
/// Liquidation penalty in basis points (5%).
pub(crate) const LIQUIDATION_PENALTY_BPS: u64 = 500;
/// BPS denominator.
const BPS_DEN: u64 = 10_000;
/// Maximum position count in a batch liquidation.
pub(crate) const MAX_BATCH_SIZE: usize = 64;
/// Maximum TWAP observations per position.
pub(crate) const MAX_OBSERVATIONS: usize = 128;

/// An AMM reserve snapshot at a specific state root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmmReserveSnapshot {
    /// State root this snapshot was extracted from.
    pub state_root: [u8; 32],
    /// Epoch of this observation.
    pub epoch: u64,
    /// Token X reserve (base asset).
    pub reserve_x: u128,
    /// Token Y reserve (quote/collateral asset).
    pub reserve_y: u128,
    /// Merkle proof that `(reserve_x, reserve_y)` exists at the expected
    /// slot in the state root.
    pub proof: Vec<[u8; 32]>,
}

impl AmmReserveSnapshot {
    /// Canonical digest of this snapshot.
    #[must_use]
    pub fn digest(&self) -> Hash32 {
        let epoch = self.epoch.to_le_bytes();
        let reserve_x = self.reserve_x.to_le_bytes();
        let reserve_y = self.reserve_y.to_le_bytes();
        let mut fields: Vec<&[u8]> = vec![
            b"BDLM_LIQ_RESERVE_V1",
            &self.state_root,
            &epoch,
            &reserve_x,
            &reserve_y,
        ];
        for node in &self.proof {
            fields.push(node);
        }
        crate::core::hash::hash_fields_bytes(&fields)
    }
}

/// A position eligible for liquidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidationPosition {
    /// Unique position identifier.
    pub position_id: u64,
    /// Debt in token X (base asset denomination).
    pub debt_x: u128,
    /// Available collateral in token Y.
    pub collateral_y: u128,
    /// Minimum health factor threshold (in BPS, 10000 = 1.0x).
    pub maintenance_threshold_bps: u64,
}

/// The result of a successful liquidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidationOutcome {
    /// The position that was liquidated.
    pub position_id: u64,
    /// Amount of collateral seized (in token Y).
    pub seized_collateral_y: u128,
    /// Amount of debt repaid (in token X).
    pub debt_repaid_x: u128,
    /// TWAP price used (Y per X, scaled by 1e18).
    pub twap_price_scaled: u128,
    /// Epoch at which the TWAP was computed.
    pub twap_epoch: u64,
    /// Remaining collateral returned to the position owner.
    pub remainder_y: u128,
}

/// Errors from the liquidation engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiquidationError {
    /// Insufficient TWAP observations.
    InsufficientObservations { got: usize, min: u64 },
    /// Too many observations.
    TooManyObservations { got: usize, max: usize },
    /// Observations not in strictly ascending epoch order.
    NonMonotonicEpochs { prev: u64, current: u64 },
    /// Zero reserve in an AMM snapshot (would cause division by zero).
    ZeroReserve { epoch: u64 },
    /// Position has no debt.
    NoDebt { position_id: u64 },
    /// Position is healthy (not eligible for liquidation).
    PositionHealthy { position_id: u64, health_bps: u64 },
    /// Batch too large.
    BatchTooLarge { got: usize, max: usize },
    /// Price overflow (TWAP price exceeds u128 max).
    PriceOverflow,
    /// Collateral underflow (impossible, defensive).
    CollateralUnderflow,
    /// State-root Merkle inclusion proof for an AMM reserve snapshot failed verification.
    InvalidReserveProof { domain_id: u32, epoch: u64 },
    /// Liquidation bonus exceeded `LIQ_BONUS_MAX_BPS`.
    BonusExceedsCap { got_bps: u64, max_bps: u64 },
    /// Requested debt repayment is zero or exceeds the close-factor ceiling.
    InvalidCloseAmount { requested: u128, max_repay: u128 },
    /// Missing delivery proof or collateral custody root for cross-domain seizure.
    MissingProofAnchor(String),
}

impl core::fmt::Display for LiquidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InsufficientObservations { got, min } => {
                write!(f, "need at least {min} TWAP observations, got {got}")
            }
            Self::TooManyObservations { got, max } => {
                write!(f, "too many observations: {got} > {max}")
            }
            Self::NonMonotonicEpochs { prev, current } => {
                write!(f, "epochs not monotonic: {prev} >= {current}")
            }
            Self::ZeroReserve { epoch } => {
                write!(f, "zero reserve at epoch {epoch}")
            }
            Self::NoDebt { position_id } => {
                write!(f, "position {position_id} has no debt")
            }
            Self::PositionHealthy {
                position_id,
                health_bps,
            } => {
                write!(f, "position {position_id} healthy at {health_bps} bps")
            }
            Self::BatchTooLarge { got, max } => {
                write!(f, "batch size {got} exceeds max {max}")
            }
            Self::PriceOverflow => write!(f, "TWAP price overflow"),
            Self::CollateralUnderflow => write!(f, "collateral underflow"),
            Self::InvalidReserveProof { domain_id, epoch } => {
                write!(
                    f,
                    "AMM reserve Merkle proof failed for domain {domain_id} at epoch {epoch}"
                )
            }
            Self::BonusExceedsCap { got_bps, max_bps } => {
                write!(
                    f,
                    "liquidation bonus {got_bps} bps exceeds cap {max_bps} bps"
                )
            }
            Self::InvalidCloseAmount {
                requested,
                max_repay,
            } => {
                write!(
                    f,
                    "liquidation close amount {requested} must be within 1..={max_repay}"
                )
            }
            Self::MissingProofAnchor(reason) => {
                write!(f, "missing cross-domain liquidation proof anchor: {reason}")
            }
        }
    }
}

/// Validate that a TWAP observation sequence is well-formed.
fn validate_observations(observations: &[AmmReserveSnapshot]) -> Result<(), LiquidationError> {
    let n = observations.len();
    if (n as u64) < MIN_TWAP_EPOCHS {
        return Err(LiquidationError::InsufficientObservations {
            got: n,
            min: MIN_TWAP_EPOCHS,
        });
    }
    if n > MAX_OBSERVATIONS {
        return Err(LiquidationError::TooManyObservations {
            got: n,
            max: MAX_OBSERVATIONS,
        });
    }
    for w in observations.windows(2) {
        if w[1].epoch <= w[0].epoch {
            return Err(LiquidationError::NonMonotonicEpochs {
                prev: w[0].epoch,
                current: w[1].epoch,
            });
        }
    }
    for obs in observations {
        if obs.reserve_x == 0 || obs.reserve_y == 0 {
            return Err(LiquidationError::ZeroReserve { epoch: obs.epoch });
        }
    }
    Ok(())
}

/// Compute the instantaneous price from a constant-product AMM.
/// Returns price as `reserve_y / reserve_x` scaled by `1e18`.
fn instant_price_scaled(reserve_x: u128, reserve_y: u128) -> Result<u128, LiquidationError> {
    // price = reserve_y / reserve_x, scaled by 1e18
    // = (reserve_y * 1e18) / reserve_x
    let scale: u128 = 1_000_000_000_000_000_000; // 1e18
    reserve_y
        .checked_mul(scale)
        .and_then(|num| num.checked_div(reserve_x))
        .ok_or(LiquidationError::PriceOverflow)
}

/// Validate that the TWAP price is a rational number (non-zero reserves).
fn validate_twap_rational_price(
    observations: &[AmmReserveSnapshot],
) -> Result<(), LiquidationError> {
    for obs in observations {
        if obs.reserve_x == 0 || obs.reserve_y == 0 {
            return Err(LiquidationError::ZeroReserve { epoch: obs.epoch });
        }
    }
    Ok(())
}

/// Compute the TWAP price from a sequence of AMM observations.
/// Uses time-weighted arithmetic mean of instantaneous prices.
fn compute_twap_price(observations: &[AmmReserveSnapshot]) -> Result<u128, LiquidationError> {
    validate_twap_rational_price(observations)?;

    // Time-weighted average: sum(price_i * duration_i) / sum(duration_i)
    // Duration of each observation is (next_epoch - this_epoch), except the
    // last which has duration 1 (it's the current price).
    let mut weighted_sum: u128 = 0;
    let mut total_duration: u128 = 0;

    for (i, obs) in observations.iter().enumerate() {
        let price = instant_price_scaled(obs.reserve_x, obs.reserve_y)?;
        let duration = observations.get(i + 1).map_or(1u128, |next| {
            u128::from(next.epoch.saturating_sub(obs.epoch))
        });
        // A sum cut off at the type would be a lower price than the average.
        weighted_sum = price
            .checked_mul(duration)
            .and_then(|weighted| weighted_sum.checked_add(weighted))
            .ok_or(LiquidationError::PriceOverflow)?;
        total_duration = total_duration.saturating_add(duration);
    }

    if total_duration == 0 {
        return Err(LiquidationError::InsufficientObservations {
            got: 0,
            min: MIN_TWAP_EPOCHS,
        });
    }

    Ok(weighted_sum / total_duration)
}

/// Default advisory warning threshold for solver quote deviation from proven
/// AMM reserve TWAP (`500` bps = `5.00%`).
pub const DEFAULT_QUOTE_DEVIATION_WARN_BPS: u64 = 500;

/// Non-binding wallet advisory comparing a solver quote against the proven
/// AMM reserve TWAP (K4-G O-G.2).
///
/// The reference price never overrides or blocks competitive solver quotes;
/// it exists solely so wallets can warn users when a quote deviates sharply
/// from settled on-chain reserves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteDeviationAdvisory {
    /// Proven AMM reserve TWAP scaled by `10^18`.
    pub reference_twap_scaled: u128,
    /// Solver-quoted price scaled by `10^18`.
    pub quoted_price_scaled: u128,
    /// Absolute deviation from `reference_twap_scaled` in basis points.
    pub deviation_bps: u64,
    /// Advisory warning threshold in basis points.
    pub warn_threshold_bps: u64,
    /// `true` when `deviation_bps > warn_threshold_bps`.
    pub exceeds_threshold: bool,
}

/// Evaluate a solver quote against proven AMM reserve observations without
/// calling any price oracle (K4-G O-G.1 & O-G.2).
///
/// # Errors
///
/// Returns [`LiquidationError`] when the observation sequence is malformed,
/// any reserve is zero, or arithmetic overflows.
pub fn evaluate_quote_against_proven_twap(
    observations: &[AmmReserveSnapshot],
    quoted_price_scaled: u128,
    warn_threshold_bps: u64,
) -> Result<QuoteDeviationAdvisory, LiquidationError> {
    // Out of order, an observation weighs nothing and the average moves.
    validate_observations(observations)?;
    let reference_twap_scaled = compute_twap_price(observations)?;
    if reference_twap_scaled == 0 {
        return Err(LiquidationError::ZeroReserve { epoch: 0 });
    }
    let diff = quoted_price_scaled.abs_diff(reference_twap_scaled);
    let deviation_bps =
        crate::unification::mul_div_floor(diff, u128::from(BPS_DEN), reference_twap_scaled)
            .and_then(|bps| u64::try_from(bps).ok())
            .unwrap_or(u64::MAX);
    Ok(QuoteDeviationAdvisory {
        reference_twap_scaled,
        quoted_price_scaled,
        deviation_bps,
        warn_threshold_bps,
        exceeds_threshold: deviation_bps > warn_threshold_bps,
    })
}

/// The scale of a price: `10^18`.
const PRICE_SCALE: u128 = 1_000_000_000_000_000_000;

/// `collateral_y / price` over `debt_x`, in basis points. The products run
/// over 256 bits: cut off at 128, a large position reads as unhealthy. A ratio
/// beyond the type is as healthy as it gets.
fn health_factor_bps(collateral_y: u128, twap_price_scaled: u128, debt_x: u128) -> u128 {
    use crate::unification::mul_div_floor;
    let value_x = mul_div_floor(collateral_y, PRICE_SCALE, twap_price_scaled.max(1));
    value_x
        .and_then(|value| mul_div_floor(value, u128::from(BPS_DEN), debt_x))
        .unwrap_or(u128::MAX)
}

/// The collateral worth `debt_x` at the price, times `multiplier_bps`, and at
/// most `available_y`.
fn seizure_y(
    debt_x: u128,
    twap_price_scaled: u128,
    multiplier_bps: u64,
    available_y: u128,
) -> u128 {
    use crate::unification::mul_div_floor;
    let multiplier = u128::from(multiplier_bps);
    let bps = u128::from(BPS_DEN);
    // Where the price times the multiplier passes the type, the debt is priced
    // first. Only a result past the type is worth all there is.
    let seized = twap_price_scaled.checked_mul(multiplier).map_or_else(
        || {
            mul_div_floor(debt_x, twap_price_scaled, PRICE_SCALE)
                .and_then(|value| mul_div_floor(value, multiplier, bps))
        },
        |price| mul_div_floor(debt_x, price, PRICE_SCALE * bps),
    );
    seized.map_or(available_y, |seized| seized.min(available_y))
}

/// Compute the amount of collateral to seize for a liquidation.
/// Returns (seized, `debt_repaid`, remainder).
fn compute_seized_collateral(
    debt_x: u128,
    collateral_y: u128,
    twap_price_scaled: u128,
) -> (u128, u128, u128) {
    let penalty_multiplier = BPS_DEN + LIQUIDATION_PENALTY_BPS; // 10500
    let seized = seizure_y(debt_x, twap_price_scaled, penalty_multiplier, collateral_y);
    let remainder = collateral_y.saturating_sub(seized);
    (seized, debt_x, remainder)
}

/// Validate the liquidation parameters are well-formed.
fn validate_liquidation_params(
    observations: &[AmmReserveSnapshot],
    positions: &[LiquidationPosition],
) -> Result<(), LiquidationError> {
    if positions.is_empty() {
        return Ok(());
    }
    if positions.len() > MAX_BATCH_SIZE {
        return Err(LiquidationError::BatchTooLarge {
            got: positions.len(),
            max: MAX_BATCH_SIZE,
        });
    }
    validate_observations(observations)?;
    Ok(())
}

/// Execute a cross-domain liquidation.
///
/// Given a TWAP observation sequence and a set of positions, computes
/// which positions are eligible for liquidation and returns the outcomes.
///
/// A position is eligible when its health factor is below its maintenance
/// threshold. Health factor is `collateral_value / debt` in BPS.
///
/// # Errors
///
/// Returns [`LiquidationError`] if the observation sequence is malformed,
/// a position has no debt, or the batch exceeds `MAX_BATCH_SIZE`.
pub fn execute_liquidation(
    observations: &[AmmReserveSnapshot],
    positions: &[LiquidationPosition],
) -> Result<Vec<LiquidationOutcome>, LiquidationError> {
    validate_liquidation_params(observations, positions)?;

    if positions.is_empty() {
        return Ok(Vec::new());
    }

    let twap_price = compute_twap_price(observations)?;
    let twap_epoch = observations.last().map_or(0, |o| o.epoch);

    let mut outcomes = Vec::new();

    for pos in positions {
        if pos.debt_x == 0 {
            return Err(LiquidationError::NoDebt {
                position_id: pos.position_id,
            });
        }

        let health_bps = health_factor_bps(pos.collateral_y, twap_price, pos.debt_x);

        if health_bps > u128::from(pos.maintenance_threshold_bps) {
            // Position is healthy, skip.
            continue;
        }

        let (seized, repaid, remainder) =
            compute_seized_collateral(pos.debt_x, pos.collateral_y, twap_price);

        outcomes.push(LiquidationOutcome {
            position_id: pos.position_id,
            seized_collateral_y: seized,
            debt_repaid_x: repaid,
            twap_price_scaled: twap_price,
            twap_epoch,
            remainder_y: remainder,
        });
    }

    Ok(outcomes)
}

/// Domain separation tag for AMM reserve Merkle leaves inside a certified domain
/// state root.
pub(crate) const LIQ_RESERVE_LEAF_TAG: &[u8] = b"BDLM_LIQ_RESERVE_LEAF_V1";

/// Maximum debt fraction repayable in one liquidation call (50% = 5,000 bps).
pub(crate) const LIQ_CLOSE_FACTOR_MAX_BPS: u64 = 5_000;

/// Maximum liquidation incentive bonus over debt repaid (15% = 1,500 bps).
pub(crate) const LIQ_BONUS_MAX_BPS: u64 = 1_500;

/// Maximum collateral legs seized across external domains in one liquidation.
const MAX_COLLATERAL_LEGS: usize = 16;

/// State-root-anchored AMM reserve observation carrying its Merkle inclusion
/// coordinates against a finalized domain state root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenReserveObservation {
    pub domain_id: u32,
    pub snapshot: AmmReserveSnapshot,
    pub leaf_index: usize,
    pub leaf_count: usize,
}

/// Compute the deterministic Merkle leaf committing an AMM reserve observation
/// inside `domain_id`'s state tree.
#[must_use]
pub(crate) fn reserve_observation_leaf(
    domain_id: u32,
    epoch: u64,
    reserve_x: u128,
    reserve_y: u128,
) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        LIQ_RESERVE_LEAF_TAG,
        &domain_id.to_le_bytes(),
        &epoch.to_le_bytes(),
        &reserve_x.to_le_bytes(),
        &reserve_y.to_le_bytes(),
    ])
}

/// Compute the Merkle root committing reserve observation leaves at one epoch.
///
/// Convenience: constructs certified domain state roots for oracle-free TWAP
/// verification and tests.
#[must_use]
pub fn build_reserve_state_root(leaves: &[Hash32]) -> Hash32 {
    crate::unification::unification_merkle_root(LIQ_RESERVE_LEAF_TAG, leaves)
}

/// Build a Merkle inclusion proof for `leaf_index` in an epoch reserve tree.
///
/// Convenience: builds inclusion proofs verified by [`ProvenReserveObservation::verify_against_state_root`].
#[must_use]
pub fn build_reserve_inclusion_proof(leaves: &[Hash32], leaf_index: usize) -> Option<Vec<Hash32>> {
    crate::unification::build_merkle_proof(LIQ_RESERVE_LEAF_TAG, leaves, leaf_index)
}

impl ProvenReserveObservation {
    /// Cryptographically verify that this AMM reserve snapshot is included in
    /// `certified_domain_state_root` (from a finalized domain checkpoint).
    ///
    /// Convenience: enforces oracle-free state-root provenance for every TWAP
    /// price observation.
    ///
    /// # Errors
    ///
    /// Returns [`LiquidationError::InvalidReserveProof`] if the root is zero,
    /// disagrees with `snapshot.state_root`, or fails Merkle verification.
    pub fn verify_against_state_root(
        &self,
        certified_domain_state_root: &Hash32,
    ) -> Result<(), LiquidationError> {
        if *certified_domain_state_root == [0u8; 32]
            || self.snapshot.state_root != *certified_domain_state_root
        {
            return Err(LiquidationError::InvalidReserveProof {
                domain_id: self.domain_id,
                epoch: self.snapshot.epoch,
            });
        }
        let leaf = reserve_observation_leaf(
            self.domain_id,
            self.snapshot.epoch,
            self.snapshot.reserve_x,
            self.snapshot.reserve_y,
        );
        if !crate::unification::verify_merkle_proof(
            LIQ_RESERVE_LEAF_TAG,
            certified_domain_state_root,
            self.leaf_index,
            self.leaf_count,
            &leaf,
            &self.snapshot.proof,
        ) {
            return Err(LiquidationError::InvalidReserveProof {
                domain_id: self.domain_id,
                epoch: self.snapshot.epoch,
            });
        }
        Ok(())
    }
}

/// Proof-carrying health verdict derived exclusively from state-root-verified
/// AMM reserves (no price oracle dependency).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofCarryingHealth {
    pub position_id: u64,
    pub debt_domain_id: u32,
    pub twap_price_scaled: u128,
    pub twap_epoch: u64,
    pub health_bps: u64,
    pub maintenance_threshold_bps: u64,
    pub liquidatable: bool,
    pub observations_commitment: Hash32,
    pub health_proof_digest: Hash32,
}

/// One cross-domain collateral leg held in object-layer custody or a Budlum-proven
/// remote account (debt on domain A, collateral spread across domains B, C, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollateralLegSpec {
    pub domain_id: u32,
    pub asset_id: Hash32,
    /// Non-zero custody or remote-account proof root anchoring this leg.
    pub custody_or_remote_root: Hash32,
    pub available_y: u128,
}

/// Deterministic collateral seizure outcome on one external domain leg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossDomainSeizureLeg {
    pub domain_id: u32,
    pub asset_id: Hash32,
    pub seized_y: u128,
    pub remainder_y: u128,
}

/// Complete proof-carrying cross-domain liquidation result binding the proven
/// health verdict, close-factor-bounded debt repayment, bonus cap, delivery
/// proof anchor on the debt domain, and deterministic collateral seizures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenLiquidationResult {
    pub health: ProofCarryingHealth,
    pub debt_repaid_x: u128,
    pub bonus_bps: u64,
    pub seized_legs: Vec<CrossDomainSeizureLeg>,
    pub delivery_proof_root: Hash32,
}

/// Derive a [`ProofCarryingHealth`] verdict for `position` after verifying every
/// [`ProvenReserveObservation`] against `certified_roots` keyed by `(domain_id, epoch)`.
///
/// # Errors
///
/// Returns [`LiquidationError`] if `position.debt_x == 0`, any observation fails
/// Merkle proof verification against `certified_roots`, or the TWAP sequence is
/// malformed.
pub(crate) fn prove_position_health(
    position: &LiquidationPosition,
    debt_domain_id: u32,
    certified_roots: &std::collections::BTreeMap<(u32, u64), Hash32>,
    observations: &[ProvenReserveObservation],
) -> Result<ProofCarryingHealth, LiquidationError> {
    if position.debt_x == 0 {
        return Err(LiquidationError::NoDebt {
            position_id: position.position_id,
        });
    }

    // The liquidator picks the observations. Reserves of two markets are not
    // one price, and an epoch left out hands its weight to the one before it:
    // three picked epochs could price a year by its worst block.
    for pair in observations.windows(2) {
        if let [before, after] = pair {
            if before.domain_id != after.domain_id {
                return Err(LiquidationError::MissingProofAnchor(format!(
                    "the observations mix the reserves of domains {} and {}",
                    before.domain_id, after.domain_id
                )));
            }
            if before.snapshot.epoch.checked_add(1) != Some(after.snapshot.epoch) {
                return Err(LiquidationError::MissingProofAnchor(format!(
                    "the observations go from epoch {} to {}; every epoch between is needed",
                    before.snapshot.epoch, after.snapshot.epoch
                )));
            }
        }
    }

    let mut snapshots = Vec::with_capacity(observations.len());
    let mut obs_digests = Vec::with_capacity(observations.len());
    for obs in observations {
        let Some(certified_root) = certified_roots.get(&(obs.domain_id, obs.snapshot.epoch)) else {
            return Err(LiquidationError::InvalidReserveProof {
                domain_id: obs.domain_id,
                epoch: obs.snapshot.epoch,
            });
        };
        obs.verify_against_state_root(certified_root)?;
        obs_digests.push(obs.snapshot.digest());
        snapshots.push(obs.snapshot.clone());
    }

    validate_observations(&snapshots)?;
    let twap_price_scaled = compute_twap_price(&snapshots)?;
    let twap_epoch = snapshots.last().map_or(0, |s| s.epoch);

    let health_bps_u128 =
        health_factor_bps(position.collateral_y, twap_price_scaled, position.debt_x);
    let health_bps = u64::try_from(health_bps_u128).unwrap_or(u64::MAX);
    let liquidatable = health_bps <= position.maintenance_threshold_bps;

    let observations_commitment =
        crate::unification::unification_merkle_root(b"BDLM_LIQ_OBSERVATIONS_V1", &obs_digests);
    let health_proof_digest = crate::core::hash::hash_fields_bytes(&[
        b"BDLM_LIQ_HEALTH_PROOF_V1",
        &position.position_id.to_le_bytes(),
        &debt_domain_id.to_le_bytes(),
        &twap_price_scaled.to_le_bytes(),
        &twap_epoch.to_le_bytes(),
        &health_bps.to_le_bytes(),
        &position.maintenance_threshold_bps.to_le_bytes(),
        &[u8::from(liquidatable)],
        &observations_commitment,
    ]);

    Ok(ProofCarryingHealth {
        position_id: position.position_id,
        debt_domain_id,
        twap_price_scaled,
        twap_epoch,
        health_bps,
        maintenance_threshold_bps: position.maintenance_threshold_bps,
        liquidatable,
        observations_commitment,
        health_proof_digest,
    })
}

/// Parameters binding a cross-domain liquidation execution request to its debt
/// domain, close amount, capped incentive bonus, and debt-domain delivery proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossDomainLiquidationParams {
    pub debt_domain_id: u32,
    pub repay_debt_x: u128,
    pub bonus_bps: u64,
    pub delivery_proof_root: Hash32,
}

/// Execute an oracle-free, proof-carrying, close-factor- and bonus-capped
/// cross-domain liquidation (debt on `params.debt_domain_id`, collateral legs
/// across arbitrary domains anchored by custody or remote-account proof roots).
///
/// Rejects fail-closed if:
/// - Any AMM reserve observation fails Merkle verification against `certified_roots`.
/// - The position is healthy (`!health.liquidatable`).
/// - `params.bonus_bps > LIQ_BONUS_MAX_BPS` or `params.repay_debt_x` is zero /
///   exceeds the 50% close-factor ceiling (`LIQ_CLOSE_FACTOR_MAX_BPS`).
/// - `params.delivery_proof_root` or any collateral leg `custody_or_remote_root`
///   is all-zero.
/// - Collateral legs are empty or exceed `MAX_COLLATERAL_LEGS`, or their sum
///   disagrees with `position.collateral_y`.
///
/// Convenience: unified oracle-free cross-domain liquidation coordinator
/// combining state-root reserve provenance with close-factor and bonus bounds.
///
/// # Errors
///
/// Returns [`LiquidationError`] on any failed proof, health, bound, or anchor check.
pub fn execute_proven_cross_domain_liquidation(
    position: &LiquidationPosition,
    certified_roots: &std::collections::BTreeMap<(u32, u64), Hash32>,
    observations: &[ProvenReserveObservation],
    collateral_legs: &[CollateralLegSpec],
    params: &CrossDomainLiquidationParams,
) -> Result<ProvenLiquidationResult, LiquidationError> {
    if params.bonus_bps > LIQ_BONUS_MAX_BPS {
        return Err(LiquidationError::BonusExceedsCap {
            got_bps: params.bonus_bps,
            max_bps: LIQ_BONUS_MAX_BPS,
        });
    }
    if params.delivery_proof_root == [0u8; 32] {
        return Err(LiquidationError::MissingProofAnchor(String::from(
            "debt-domain delivery_proof_root must be non-zero",
        )));
    }
    if collateral_legs.is_empty() || collateral_legs.len() > MAX_COLLATERAL_LEGS {
        return Err(LiquidationError::MissingProofAnchor(format!(
            "collateral_legs count must be within 1..={MAX_COLLATERAL_LEGS}"
        )));
    }

    let mut total_leg_collateral = 0u128;
    for leg in collateral_legs {
        if leg.custody_or_remote_root == [0u8; 32] {
            return Err(LiquidationError::MissingProofAnchor(format!(
                "collateral leg on domain {} missing non-zero custody/remote root",
                leg.domain_id
            )));
        }
        total_leg_collateral = total_leg_collateral
            .checked_add(leg.available_y)
            .ok_or(LiquidationError::PriceOverflow)?;
    }
    if total_leg_collateral != position.collateral_y {
        return Err(LiquidationError::MissingProofAnchor(format!(
            "sum of collateral legs ({total_leg_collateral}) disagrees with position.collateral_y ({})",
            position.collateral_y
        )));
    }

    let health = prove_position_health(
        position,
        params.debt_domain_id,
        certified_roots,
        observations,
    )?;
    if !health.liquidatable {
        return Err(LiquidationError::PositionHealthy {
            position_id: position.position_id,
            health_bps: health.health_bps,
        });
    }

    let max_repay = crate::unification::mul_div_floor(
        position.debt_x,
        u128::from(LIQ_CLOSE_FACTOR_MAX_BPS),
        u128::from(BPS_DEN),
    )
    .unwrap_or(position.debt_x)
    .max(1)
    .min(position.debt_x);
    if params.repay_debt_x == 0 || params.repay_debt_x > max_repay {
        return Err(LiquidationError::InvalidCloseAmount {
            requested: params.repay_debt_x,
            max_repay,
        });
    }

    let target_seize_y = seizure_y(
        params.repay_debt_x,
        health.twap_price_scaled,
        BPS_DEN.saturating_add(params.bonus_bps),
        position.collateral_y,
    );

    // Deterministic canonical ordering by `(domain_id, asset_id)` so seizure is
    // caller-order-independent across multi-domain collateral legs.
    let mut sorted_legs = collateral_legs.to_vec();
    sorted_legs.sort_by_key(|l| (l.domain_id, l.asset_id));

    let mut remaining_to_seize = target_seize_y;
    let mut seized_legs = Vec::with_capacity(sorted_legs.len());
    for leg in sorted_legs {
        let take = remaining_to_seize.min(leg.available_y);
        let remainder = leg.available_y.saturating_sub(take);
        remaining_to_seize = remaining_to_seize.saturating_sub(take);
        if take > 0 {
            seized_legs.push(CrossDomainSeizureLeg {
                domain_id: leg.domain_id,
                asset_id: leg.asset_id,
                seized_y: take,
                remainder_y: remainder,
            });
        }
    }

    Ok(ProvenLiquidationResult {
        health,
        debt_repaid_x: params.repay_debt_x,
        bonus_bps: params.bonus_bps,
        seized_legs,
        delivery_proof_root: params.delivery_proof_root,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_observations(prices: &[(u64, u128, u128)]) -> Vec<AmmReserveSnapshot> {
        prices
            .iter()
            .map(|(epoch, rx, ry)| AmmReserveSnapshot {
                state_root: [0xAA; 32],
                epoch: *epoch,
                reserve_x: *rx,
                reserve_y: *ry,
                proof: vec![[0x01; 32]],
            })
            .collect()
    }

    /// Prices whose products pass 128 bits. The sum used to stop at the type,
    /// so the average came out too low, and the deviation of a quote shrank
    /// until it warned of nothing.
    #[test]
    fn a_large_price_is_averaged_and_compared_whole() {
        const HIGH: u128 = 200_000_000_000_000_000_000;
        let epochs = MIN_TWAP_EPOCHS + 1;
        let high: Vec<_> = (1..=epochs).map(|epoch| (epoch, 1, HIGH)).collect();
        assert!(matches!(
            compute_twap_price(&make_observations(&high)),
            Err(LiquidationError::PriceOverflow)
        ));

        let price = 10_000_000_000_000_000_u128;
        let fair: Vec<_> = (1..=epochs).map(|epoch| (epoch, 1, price)).collect();
        let twap = price * PRICE_SCALE;
        let advice =
            |quote| evaluate_quote_against_proven_twap(&make_observations(&fair), quote, 500);
        let honest = advice(twap).unwrap();
        assert_eq!((honest.deviation_bps, honest.exceeds_threshold), (0, false));
        let tenfold = advice(twap * 10).unwrap();
        assert_eq!(
            (tenfold.deviation_bps, tenfold.exceeds_threshold),
            (90_000, true)
        );

        let mut shuffled = make_observations(&fair);
        shuffled.swap(0, 1);
        assert!(matches!(
            evaluate_quote_against_proven_twap(&shuffled, twap, 500),
            Err(LiquidationError::NonMonotonicEpochs { .. })
        ));
    }

    /// Amounts in 18-decimal units: the products pass 128 bits. They used to
    /// stop there, and a position worth three times its debt was liquidated.
    #[test]
    fn a_large_position_is_priced_whole() {
        const UNIT: u128 = 1_000_000_000_000_000_000;
        let price = 2 * UNIT;
        let debt = 1_000_000 * UNIT;
        assert_eq!(health_factor_bps(6 * debt, price, debt), 30_000);
        assert_eq!(health_factor_bps(u128::MAX, 1, 1), u128::MAX);
        assert_eq!(seizure_y(debt, price, 10_500, 6 * debt), debt * 21 / 10);
        assert_eq!(seizure_y(debt, price, 10_500, debt), debt);
        // A price that passes the type once multiplied: one unit of debt still
        // costs its price and the bonus, not the whole collateral.
        let dear = 100_000_000_000_000_000 * UNIT;
        assert_eq!(
            seizure_y(1, dear, 10_500, u128::MAX),
            105_000_000_000_000_000
        );
        assert_eq!(seizure_y(u128::MAX, price, 10_500, 7), 7);
    }

    #[test]
    fn valid_liquidation_seizes_correct_collateral() {
        // price Y/X = 2.0 (reserve_y=200, reserve_x=100); debt_x=1000 costs 2000 Y,
        // so collateral_y=2500 has health factor 12_500 bps (< 15_000 bps threshold).
        let obs = make_observations(&[(1, 100, 200), (2, 100, 200), (3, 100, 200)]);
        let positions = vec![LiquidationPosition {
            position_id: 1,
            debt_x: 1000,
            collateral_y: 2500,
            maintenance_threshold_bps: 15_000, // 1.5x
        }];
        let outcomes = execute_liquidation(&obs, &positions).expect("liquidation");
        assert_eq!(outcomes.len(), 1);
        let o = &outcomes[0];
        assert_eq!(o.position_id, 1);
        // debt_in_y = 1000 * 2e18 * 10500 / (1e18 * 10000) = 1000 * 2 * 1.05 = 2100
        assert_eq!(o.debt_repaid_x, 1000);
        assert_eq!(o.seized_collateral_y, 2100);
        assert_eq!(o.remainder_y, 2500 - 2100);
    }

    #[test]
    fn healthy_position_is_not_liquidated() {
        let obs = make_observations(&[
            (1, 100, 100), // price = 1.0
            (2, 100, 100),
            (3, 100, 100),
        ]);
        let positions = vec![LiquidationPosition {
            position_id: 1,
            debt_x: 100,
            collateral_y: 1000, // health = 1000/100 = 10x, well above 1.5x
            maintenance_threshold_bps: 15_000,
        }];
        let outcomes = execute_liquidation(&obs, &positions).expect("no crash");
        assert!(
            outcomes.is_empty(),
            "healthy position should not be liquidated"
        );
    }

    #[test]
    fn too_few_observations_is_refused() {
        let obs = make_observations(&[(1, 100, 200), (2, 100, 200)]);
        let positions = vec![LiquidationPosition {
            position_id: 1,
            debt_x: 100,
            collateral_y: 50,
            maintenance_threshold_bps: 15_000,
        }];
        let err = execute_liquidation(&obs, &positions).unwrap_err();
        assert!(matches!(
            err,
            LiquidationError::InsufficientObservations { got: 2, min: 3 }
        ));
    }

    #[test]
    fn non_monotonic_epochs_are_refused() {
        let obs = make_observations(&[(1, 100, 200), (3, 100, 200), (2, 100, 200)]);
        let positions = vec![LiquidationPosition {
            position_id: 1,
            debt_x: 100,
            collateral_y: 50,
            maintenance_threshold_bps: 15_000,
        }];
        let err = execute_liquidation(&obs, &positions).unwrap_err();
        assert!(matches!(
            err,
            LiquidationError::NonMonotonicEpochs {
                prev: 3,
                current: 2
            }
        ));
    }

    #[test]
    fn zero_reserve_is_refused() {
        let obs = make_observations(&[(1, 100, 200), (2, 0, 200), (3, 100, 200)]);
        let positions = vec![LiquidationPosition {
            position_id: 1,
            debt_x: 100,
            collateral_y: 50,
            maintenance_threshold_bps: 15_000,
        }];
        let err = execute_liquidation(&obs, &positions).unwrap_err();
        assert!(matches!(err, LiquidationError::ZeroReserve { epoch: 2 }));
    }

    #[test]
    fn zero_debt_position_is_refused() {
        let obs = make_observations(&[(1, 100, 200), (2, 100, 200), (3, 100, 200)]);
        let positions = vec![LiquidationPosition {
            position_id: 1,
            debt_x: 0,
            collateral_y: 5000,
            maintenance_threshold_bps: 15_000,
        }];
        let err = execute_liquidation(&obs, &positions).unwrap_err();
        assert!(matches!(err, LiquidationError::NoDebt { position_id: 1 }));
    }

    #[test]
    fn batch_too_large_is_refused() {
        let obs = make_observations(&[(1, 100, 200), (2, 100, 200), (3, 100, 200)]);
        let positions = (0..=MAX_BATCH_SIZE)
            .map(|i| LiquidationPosition {
                position_id: i as u64,
                debt_x: 100,
                collateral_y: 50,
                maintenance_threshold_bps: 15_000,
            })
            .collect::<Vec<_>>();
        let err = execute_liquidation(&obs, &positions).unwrap_err();
        assert!(matches!(err, LiquidationError::BatchTooLarge { .. }));
    }

    #[test]
    fn collateral_capped_at_position_balance() {
        // debt=1000, price=2.0, penalty=5% => debt_in_y = 2100
        // but collateral_y = 1500 < 2100, so seize only 1500
        let obs = make_observations(&[(1, 100, 200), (2, 100, 200), (3, 100, 200)]);
        let positions = vec![LiquidationPosition {
            position_id: 1,
            debt_x: 1000,
            collateral_y: 1500, // less than 2100
            maintenance_threshold_bps: 15_000,
        }];
        let outcomes = execute_liquidation(&obs, &positions).expect("ok");
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].seized_collateral_y, 1500); // capped
        assert_eq!(outcomes[0].remainder_y, 0);
    }

    #[test]
    fn twap_price_varies_with_reserves() {
        // Epoch 1: price = 200/100 = 2.0
        // Epoch 2: price = 400/100 = 4.0
        // Epoch 3: price = 300/100 = 3.0
        // TWAP = (2.0 * 1 + 4.0 * 1 + 3.0) / 3 = (2 + 4 + 3) / 3 = 3.0
        let obs = make_observations(&[(1, 100, 200), (2, 100, 400), (3, 100, 300)]);
        let positions = vec![LiquidationPosition {
            position_id: 1,
            debt_x: 100,
            collateral_y: 100, // very low collateral, will be unhealthy
            maintenance_threshold_bps: 15_000,
        }];
        let outcomes = execute_liquidation(&obs, &positions).expect("ok");
        assert_eq!(outcomes.len(), 1);
        // TWAP should be 3.0e18
        assert_eq!(outcomes[0].twap_price_scaled, 3_000_000_000_000_000_000);
    }

    #[test]
    fn empty_positions_returns_empty() {
        let obs = make_observations(&[(1, 100, 200), (2, 100, 200), (3, 100, 200)]);
        let outcomes = execute_liquidation(&obs, &[]).expect("ok");
        assert!(outcomes.is_empty());
    }
}

/// A liquidation as it arrives on chain: everything the engine needs, in one
/// object, so the door does not have to invent a wire format.
///
/// The fields are the engine's five inputs verbatim and nothing is derived
/// here. No transaction carries one yet. A door that takes it must replace the
/// claimed roots with the ones this chain accepted, and must read the position
/// and its legs from state: the engine checks them against each other only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidationRequest {
    /// The position being liquidated.
    pub position: LiquidationPosition,
    /// Roots the sender claims are final, keyed by `(domain, epoch)`.
    ///
    /// The sender supplies these because only it knows which epochs its
    /// observations cite; a door keeps only those the chain has accepted.
    #[serde(with = "crate::core::map_keys")]
    pub certified_roots: std::collections::BTreeMap<(u32, u64), Hash32>,
    /// Reserve observations, each carrying its own inclusion proof.
    pub observations: Vec<ProvenReserveObservation>,
    /// The collateral legs the position claims, one per source domain.
    pub collateral_legs: Vec<CollateralLegSpec>,
    /// Caps and the delivery anchor.
    pub params: CrossDomainLiquidationParams,
}

impl LiquidationRequest {
    /// Whether the request carries any evidence at all.
    ///
    /// A request with no observations cannot prove health, so it is refused
    /// before the engine's heavier checks run - and, more importantly, before
    /// any caller could mistake "the engine returned nothing" for "nothing was
    /// wrong".
    #[must_use]
    pub fn has_evidence(&self) -> bool {
        !self.certified_roots.is_empty() && !self.observations.is_empty()
    }
}

#[cfg(test)]
mod certified_roots_tests {
    use super::*;

    #[test]
    fn liquidation_request_certified_roots_serialize_as_string_keys() {
        let mut roots = std::collections::BTreeMap::new();
        roots.insert((7u32, 12u64), [0xabu8; 32]);
        let request = LiquidationRequest {
            position: LiquidationPosition {
                position_id: 1,
                debt_x: 1_000,
                collateral_y: 2_000,
                maintenance_threshold_bps: 8_000,
            },
            certified_roots: roots,
            observations: Vec::new(),
            collateral_legs: Vec::new(),
            params: CrossDomainLiquidationParams {
                debt_domain_id: 7,
                repay_debt_x: 500,
                bonus_bps: 100,
                delivery_proof_root: [0u8; 32],
            },
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(
            json.contains("\"7:12\""),
            "certified_roots must key by string: {json}"
        );
        let back: LiquidationRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.certified_roots, request.certified_roots);
    }
}
