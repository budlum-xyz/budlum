//! Reporting one file of a circle: see [`bud_core::report`].

use crate::circle::{Circle, CircleError};
use crate::shelf::Kit;
use bud_core::circle_book::Id;
pub use bud_core::report::Report;

/// Reports `version`.
///
/// # Errors
///
/// [`CircleError`].
pub fn of(
    kit: &mut Kit<'_>,
    circle: &mut Circle,
    version: &Id,
    reason: &str,
) -> Result<Report, CircleError> {
    let (item, object, proof) = circle.born(kit, version)?;
    Ok(Report::new(&item, object, proof, reason))
}
