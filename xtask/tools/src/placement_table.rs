//! Off-chain `placement-table` calculator for the BFT placement base.
//!
//! The chain places every segment by rule: of `n` Full holders it tolerates
//! `f = floor((n - 1) / 3)` failures and gives each holder
//! `s = ceil((k + 2) / (n - f))` symbols, so any `n - f` of them still hold
//! `k + 2` symbols and the segment decodes. Redundancy is `n * s / k`, at most
//! 1.5x. This tool computes the published rows for `k = 4096`, checks that
//! `src/bud/placement.rs` carries the same formula, and reports, off chain and
//! in floating point (consensus code never touches floats), the probability
//! that more than `f` holders of one segment are lost inside one loss-and-
//! repair window at a given annual Full loss rate.

use std::fmt::Write as _;
use std::path::Path;

/// Inputs of the off-chain table.
#[derive(Debug, Clone, Copy)]
pub struct PlacementModelInputs {
    /// Source symbols per segment (`k = 4096`).
    pub k: u32,
    /// Annual permanent loss rate of one Full holder (`lambda_F`).
    pub lambda_full: f64,
    /// Loss time plus repair time, in years: a holder unseen for a day is
    /// lost, and its renewal is drawn at the next epoch boundary.
    pub window_years: f64,
    /// Largest redundancy the base may reach (`1.5`).
    pub max_redundancy: f64,
}

impl Default for PlacementModelInputs {
    fn default() -> Self {
        Self {
            k: 4096,
            lambda_full: 0.20,
            window_years: 2.0 / 365.0,
            max_redundancy: 1.5,
        }
    }
}

/// One row of the base: `n` Full holders, `f` tolerated failures, `s`
/// symbols each.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BaseRow {
    /// Full holders.
    pub n_full: u32,
    /// Tolerated failures.
    pub faults: u32,
    /// Symbols per holder.
    pub per_holder: u32,
    /// `n * s / k`.
    pub redundancy: f64,
    /// Probability that more than `f` holders are lost inside one window.
    pub window_loss: f64,
}

/// The network sizes the published table lists.
pub const TABLE_SIZES: [u32; 5] = [4, 7, 10, 16, 128];

/// The fault base of `n` Full holders over `k` source symbols, as the chain
/// computes it.
#[must_use]
pub const fn fault_base(n: u32, k: u32) -> (u32, u32) {
    if n == 0 {
        return (0, 0);
    }
    let f = (n - 1) / 3;
    (f, (k + 2).div_ceil(n - f))
}

/// `P(X > f)` for `X ~ Binomial(n, p)`.
#[must_use]
pub fn failure_probability(n: u32, f: u32, p: f64) -> f64 {
    let mut total = 0.0;
    let mut coeff = 1.0_f64;
    for i in 0..=n {
        if i > 0 {
            coeff = coeff * f64::from(n - i + 1) / f64::from(i);
        }
        if i > f {
            total += coeff
                * p.powi(i32::try_from(i).unwrap_or(i32::MAX))
                * (1.0 - p).powi(i32::try_from(n - i).unwrap_or(i32::MAX));
        }
    }
    total
}

/// Compute the published rows and check each against the base's promises:
/// `n - f` holders keep `k + 2` symbols and redundancy stays within bound.
///
/// # Errors
///
/// A row that breaks either promise.
pub fn compute_canonical_table(inputs: &PlacementModelInputs) -> Result<Vec<BaseRow>, String> {
    let p = 1.0 - (-inputs.lambda_full * inputs.window_years).exp();
    let mut rows = Vec::new();
    for n in TABLE_SIZES {
        let (f, s) = fault_base(n, inputs.k);
        let survivors = u64::from(n - f) * u64::from(s);
        if survivors < u64::from(inputs.k) + 2 {
            return Err(format!(
                "n = {n}: {survivors} surviving symbols are fewer than k + 2"
            ));
        }
        let redundancy = f64::from(n) * f64::from(s) / f64::from(inputs.k);
        if redundancy > inputs.max_redundancy + 1e-9 {
            return Err(format!(
                "n = {n}: redundancy {redundancy:.3} exceeds {}",
                inputs.max_redundancy
            ));
        }
        rows.push(BaseRow {
            n_full: n,
            faults: f,
            per_holder: s,
            redundancy,
            window_loss: failure_probability(n, f, p),
        });
    }
    Ok(rows)
}

/// Run the `placement-table` tool and check `src/bud/placement.rs` uses the
/// same fault base.
///
/// # Errors
///
/// A broken row, or a `placement.rs` whose formula drifted.
pub fn run(root: &Path, _args: &[&str]) -> Result<String, String> {
    let rows = compute_canonical_table(&PlacementModelInputs::default())?;
    let placement_src = std::fs::read_to_string(root.join("src/bud/placement.rs"))
        .map_err(|e| format!("src/bud/placement.rs: {e}"))?;
    for needle in [
        "pub const fn fault_base",
        "let f = (n - 1) / 3;",
        "(k + 2).div_ceil(n - f)",
    ] {
        if !placement_src.contains(needle) {
            return Err(format!(
                "src/bud/placement.rs no longer computes the base as `{needle}`"
            ));
        }
    }
    let mut report = String::from("n_full,f,s,redundancy,window_loss\n");
    for r in &rows {
        let _ = writeln!(
            report,
            "{},{},{},{:.3},{:.3e}",
            r.n_full, r.faults, r.per_holder, r.redundancy, r.window_loss
        );
    }
    Ok(report)
}

/// Self-test: the published `k = 4096` rows reproduce, and a bound the base
/// cannot meet is refused.
///
/// # Errors
///
/// When the table or the canary does not behave.
pub fn self_test() -> Result<String, String> {
    let rows = compute_canonical_table(&PlacementModelInputs::default())?;
    let published = [
        (4, 1, 1366),
        (7, 2, 820),
        (10, 3, 586),
        (16, 5, 373),
        (128, 42, 48),
    ];
    for ((n, f, s), row) in published.iter().zip(&rows) {
        if (row.n_full, row.faults, row.per_holder) != (*n, *f, *s) {
            return Err(format!(
                "row n = {n}: computed f = {}, s = {}; published f = {f}, s = {s}",
                row.faults, row.per_holder
            ));
        }
    }
    let tight = PlacementModelInputs {
        max_redundancy: 1.2,
        ..PlacementModelInputs::default()
    };
    if compute_canonical_table(&tight).is_ok() {
        return Err(String::from("canary: a 1.2x redundancy bound passed"));
    }
    Ok(String::from(
        "placement-table canary OK: the five published k = 4096 rows reproduce; an unreachable redundancy bound fails.",
    ))
}
