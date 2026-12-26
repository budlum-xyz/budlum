//! Off-chain `placement-table` calculator for the BFT placement base.
//!
//! The chain places every segment by rule: of `n` Full holders it tolerates
//! `f = floor((n - 1) / 3)` failures and gives each holder
//! `s = ceil((k + 2) / (n - f))` symbols, so any `n - f` of them still hold
//! `k + 2` symbols and the segment decodes. Redundancy is `n * s / k`, at most
//! 1.5x. This tool computes the published rows for `k = 4096`, checks that
//! `crates/bud-core/src/placement.rs` carries the same formula, and reports, off chain and
//! in floating point (consensus code never touches floats), the probability
//! that more than `f` holders of one segment are lost inside one loss-and-
//! repair window at a given annual Full loss rate.
//!
//! Those are rule 1's rows. Under rule 2 the uploader picks a class, `f` is
//! the class's number for `n` (`class_rule`), and the first `f + r` holders
//! take one symbol more than the rest; [`class_rows`] lists what that costs.

use crate::class_rule::{faults, AIMS};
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

/// The network sizes the classes are listed at.
pub const CLASS_SIZES: [u32; 7] = [4, 16, 64, 128, 256, 512, 1_024];

/// One rule-2 row: a class at `n` Full holders.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClassRow {
    /// The class.
    pub class: &'static str,
    /// Full holders.
    pub n_full: u32,
    /// Tolerated failures.
    pub faults: u32,
    /// Symbols of every holder.
    pub each: u32,
    /// Holders that take one more.
    pub one_more: u32,
    /// Placed symbols over `k`.
    pub redundancy: f64,
}

/// Every class at every listed size over `k` source symbols, checked: the
/// holders left after the `f` fullest vanish keep `k + 2` symbols, and
/// redundancy stays under `max_redundancy`.
///
/// # Errors
///
/// A row that breaks either promise.
pub fn class_rows(k: u32, max_redundancy: f64) -> Result<Vec<ClassRow>, String> {
    let mut rows = Vec::new();
    for aim in &AIMS {
        for n in CLASS_SIZES {
            let f = faults(n, aim);
            let (each, r) = ((k + 2) / (n - f), (k + 2) % (n - f));
            let one_more = if r == 0 { 0 } else { f + r };
            let left = u64::from(each) * u64::from(n - f) + u64::from(one_more.saturating_sub(f));
            let total = u64::from(each) * u64::from(n) + u64::from(one_more);
            let drawn =
                u32::try_from(total).map_err(|e| format!("{} at n = {n}: {e}", aim.name))?;
            let redundancy = f64::from(drawn) / f64::from(k);
            if left < u64::from(k) + 2 || redundancy > max_redundancy + 1e-9 {
                return Err(format!(
                    "{} at n = {n}: {left} surviving symbols, redundancy {redundancy:.3}",
                    aim.name
                ));
            }
            rows.push(ClassRow {
                class: aim.name,
                n_full: n,
                faults: f,
                each,
                one_more,
                redundancy,
            });
        }
    }
    Ok(rows)
}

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

/// Run the `placement-table` tool and check `crates/bud-core/src/placement.rs` uses the
/// same fault base.
///
/// # Errors
///
/// A broken row, or a `placement.rs` whose formula drifted.
pub fn run(root: &Path, _args: &[&str]) -> Result<String, String> {
    let rows = compute_canonical_table(&PlacementModelInputs::default())?;
    let placement_src = std::fs::read_to_string(root.join("crates/bud-core/src/placement.rs"))
        .map_err(|e| format!("crates/bud-core/src/placement.rs: {e}"))?;
    for needle in [
        "pub const fn fault_base",
        "let f = (n - 1) / 3;",
        "(k + 2).div_ceil(n - f)",
        "pub fn holder_faults",
        "let need = k.saturating_add(2);",
        "f.saturating_add(r).min(n)",
    ] {
        if !placement_src.contains(needle) {
            return Err(format!(
                "crates/bud-core/src/placement.rs no longer computes the base as `{needle}`"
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
    report.push_str("\nclass,n_full,f,each,one_more,redundancy\n");
    for r in class_rows(4_096, 1.5)? {
        let _ = writeln!(
            report,
            "{},{},{},{},{},{:.3}",
            r.class, r.n_full, r.faults, r.each, r.one_more, r.redundancy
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
    let rows = class_rows(4_096, 1.5)?;
    let at = |class: &str, n: u32| {
        rows.iter()
            .find(|r| r.class == class && r.n_full == n)
            .map(|r| (r.faults, r.each, r.one_more))
    };
    if at("kale", 128) != Some((42, 47, 98)) || at("kale", 1_024) != Some((177, 4, 887)) {
        return Err(format!("the class rows moved: {rows:?}"));
    }
    if class_rows(4_096, 1.4).is_ok() {
        return Err(String::from("canary: a 1.4x bound on the classes passed"));
    }
    Ok(String::from(
        "placement-table canary OK: the published k = 4096 rows of both rules reproduce; an unreachable redundancy bound fails.",
    ))
}
