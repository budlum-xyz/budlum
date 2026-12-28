//! Giving a file from one circle to another.
//!
//! To share is to let read; the NFT stays with its owner. A small file lies
//! in a volume with others, so it is written into the other circle's volume:
//! the key of a volume with other files in it is never handed out. A large
//! file that has volumes of its own is shared without a byte: the other
//! circle's journal gets the keys of those volumes, and from the key of one
//! volume no other comes.

use crate::circle::{Circle, CircleError, New};
use crate::shelf::Kit;
use bud_core::circle_book::{Id, Place};

/// How a file went into the other circle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shared {
    /// Its volumes' keys were written into the journal; no byte was.
    ByKey(Id),
    /// It waits for a volume of the other circle.
    ByVolume(Id),
}

impl Shared {
    /// The version in the other circle.
    #[must_use]
    pub const fn version(self) -> Id {
        match self {
            Self::ByKey(id) | Self::ByVolume(id) => id,
        }
    }
}

/// Shares `version` of `from` with `to`. One copy is kept: when the bytes go
/// into the other circle's volume, the row here points there, and the file
/// leaves this circle's volumes with their next writing.
///
/// # Errors
///
/// [`CircleError`].
pub fn share(
    kit: &mut Kit<'_>,
    from: &mut Circle,
    to: &mut Circle,
    version: &Id,
) -> Result<Shared, CircleError> {
    from.sync(kit)?;
    let files = from.files();
    let row = files
        .row(version)
        .ok_or(CircleError::Unknown)?
        .version
        .clone();
    if let Some(at) = from.alone(version) {
        return Ok(Shared::ByKey(to.add_given(&row, at, kit.now)));
    }
    let content = from.read(kit, version)?;
    let new = New {
        name: row.name.clone(),
        kind: row.kind.clone(),
        time: row.time,
        over: Vec::new(),
    };
    let there = to.add(kit, new, content)?;
    // The other circle has to hold it before this one lets go of it.
    to.flush(kit)?;
    from.moved(
        *version,
        Place::Shared {
            circle: *to.id(),
            version: there,
        },
        kit.now,
    );
    Ok(Shared::ByVolume(there))
}

/// Takes a shared file back: `there` leaves the other circle, and its
/// volumes are written again without it. A file that was shared by the keys
/// of its volumes moves into new ones. Who has downloaded it keeps it.
///
/// # Errors
///
/// [`CircleError::NotYours`] when another device added it.
pub fn unshare(
    kit: &mut Kit<'_>,
    from: &mut Circle,
    to: &mut Circle,
    version: &Id,
    there: &Id,
) -> Result<(), CircleError> {
    to.sync(kit)?;
    let files = from.files();
    let row = files.row(version).ok_or(CircleError::Unknown)?;
    let content = match &row.version.at {
        Place::Shared { .. } => to.read(kit, there)?,
        _ => from.read(kit, version)?,
    };
    from.take_in(kit, version, content)?;
    from.flush(kit)?;
    to.delete(&[*there], kit.now)
}

/// The content of a version, wherever its one copy is.
///
/// # Errors
///
/// [`CircleError::Unknown`] when the circle it lies in is not among `others`.
pub fn read(
    kit: &mut Kit<'_>,
    circle: &mut Circle,
    others: &mut [&mut Circle],
    version: &Id,
) -> Result<Vec<u8>, CircleError> {
    let files = circle.files();
    let at = files.row(version).map(|r| r.version.at.clone());
    if let Some(Place::Shared {
        circle: id,
        version: there,
    }) = at
    {
        let other = others
            .iter_mut()
            .find(|c| *c.id() == id)
            .ok_or(CircleError::Unknown)?;
        return other.read(kit, &there);
    }
    circle.read(kit, version)
}
