//! What a Garden says about an object whose holders are away.
//!
//! The chain marks a holder lost once it has been unseen past its class loss
//! time and renews its shares elsewhere. In a Garden the holders are the
//! members' own phones: a phone that is off for a week still keeps every
//! byte it held. So a Garden never reports content as lost while a holder
//! that may still keep it exists; it reports it unreachable, and readable
//! again when enough holders come back.

use crate::bud::holdings::ShareHealth;

/// What a member sees for one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// Enough holders answer now to rebuild the object.
    Readable,
    /// Too few holders answer now; some that may keep it are away.
    Unreachable,
    /// No holder keeps any share: every one left or was replaced and the
    /// replacements left too.
    Lost,
}

impl Availability {
    /// The stable word the interface shows.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Readable => "readable",
            Self::Unreachable => "unreachable",
            Self::Lost => "lost",
        }
    }
}

/// One holder of one object as a Garden node sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holder {
    /// What the chain reports for the holder.
    pub health: ShareHealth,
    /// Whether the holder answered this node recently.
    pub online: bool,
    /// Whether the holder is still a member of the Garden.
    pub member: bool,
}

/// The availability of an object that needs `needed` answering holders.
///
/// A holder the chain calls lost but that is still a member may be a phone
/// that was off: it counts as away, not as gone.
#[must_use]
pub fn availability(needed: usize, holders: &[Holder]) -> Availability {
    let answering = holders
        .iter()
        .filter(|h| h.online && h.member && h.health != ShareHealth::Gone)
        .count();
    if needed > 0 && answering >= needed {
        return Availability::Readable;
    }
    let may_keep = holders
        .iter()
        .any(|h| h.member && h.health != ShareHealth::Gone);
    if may_keep {
        Availability::Unreachable
    } else {
        Availability::Lost
    }
}
