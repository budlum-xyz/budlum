//! The visibility of an object and the card its NFT shows.
//!
//! | State | Seen on chain | Who opens | NFT card |
//! |---|---|---|---|
//! | `Sealed` | commitment, size class, owner, lifetime | the owner | the neutral sealed card |
//! | `Granted` | + grant rows (not whom they name) | owner and grant holders | the same card |
//! | `Once` | + a `ONCE` row escrowed with the board | the first claimant, once | the same card |
//! | `Listed` | + a listing (title, price, optional open preview) | a buyer | the preview, or the sealed card |
//! | `Public` | the public record and metadata | anyone | the image, its text beneath |
//!
//! Transitions follow the transactions that make them: a grant
//! (`IssueViewGrant`), its revocation (`RevokeViewGrant`), a one-time claim
//! (`ConsumeGrant`), a listing and a purchase, `publish` and `reseal`. The
//! rule of [`crate::privacy::data_layering`] holds: in place, a state only
//! moves toward more disclosure or back to where it started; the reverse
//! direction (public to sealed) is always a **new object**, since what was
//! public cannot be made secret again, only no longer served. Publishing
//! is a new object too: the public record is another commitment.
//!
//! WIRING: `bud storage publish` and `reseal` check their move here,
//! `BudRegistry` checks a Polen listing and purchase here, and
//! `bud storage ls` prints each entry's card.

use super::grants::GrantPolicy;
use crate::privacy::data_layering::DataPrivacyLayer;

/// Where an object stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// Only the owner opens it.
    Sealed,
    /// The owner and grant holders open it.
    Granted,
    /// One claimant opens it, once, through the board.
    Once,
    /// Listed for sale.
    Listed,
    /// Anyone opens it.
    Public,
}

/// A step that changes visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Move {
    /// `IssueViewGrant` with this policy.
    Grant(GrantPolicy),
    /// `RevokeViewGrant` of the last live grant.
    RevokeLast,
    /// `ConsumeGrant` of the one-time grant.
    Consume,
    /// A listing.
    List,
    /// A purchase of the listing.
    Purchase,
    /// `publish`: a public object, the NFT moved to it.
    Publish,
    /// `reseal`: a sealed object, the NFT moved to it, the public one
    /// deleted.
    Reseal,
}

/// Where a move lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Landing {
    /// The same object, in this state.
    InPlace(Visibility),
    /// A new object, in this state.
    NewObject(Visibility),
}

/// The card an NFT shows for its object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Card {
    /// The neutral sealed card: no image, no text.
    Sealed,
    /// A listing's open preview.
    Preview,
    /// The image with its text beneath.
    Open,
}

/// Why a move was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{from:?} does not take {step:?}")]
pub struct VisibilityError {
    /// The state.
    pub from: Visibility,
    /// The refused move.
    pub step: Move,
}

/// Where `step` takes an object in state `from`.
///
/// # Errors
///
/// [`VisibilityError`] for a move the state does not take: a grant on
/// public content (anyone reads it already), a revocation with no grant,
/// a claim with no one-time grant, a purchase with no listing, publishing
/// what is public or resealing what is sealed.
pub fn step(from: Visibility, step: Move) -> Result<Landing, VisibilityError> {
    use Visibility::{Granted, Listed, Once, Public, Sealed};
    let refuse = Err(VisibilityError { from, step });
    Ok(match (from, step) {
        (Sealed | Granted, Move::Grant(policy)) if policy.contains(GrantPolicy::ONCE) => {
            Landing::InPlace(if from == Sealed { Once } else { Granted })
        }
        (Sealed | Granted | Once, Move::Grant(_)) => Landing::InPlace(Granted),
        (Granted, Move::RevokeLast) | (Once, Move::Consume) => Landing::InPlace(Sealed),
        (Sealed, Move::List) => Landing::InPlace(Listed),
        (Listed, Move::Purchase) => Landing::InPlace(Granted),
        (Sealed | Granted | Once | Listed, Move::Publish) => Landing::NewObject(Public),
        (Public, Move::Reseal) => Landing::NewObject(Sealed),
        _ => return refuse,
    })
}

/// The card an object in state `v` shows; `preview` says whether its
/// listing carries an open preview.
#[must_use]
pub const fn card(v: Visibility, preview: bool) -> Card {
    match v {
        Visibility::Public => Card::Open,
        Visibility::Listed if preview => Card::Preview,
        _ => Card::Sealed,
    }
}

/// The data layer a state sits in: public content is `K1Public`; every
/// other state keeps zero plaintext on chain (`K3Confidential`).
#[must_use]
pub const fn layer(v: Visibility) -> DataPrivacyLayer {
    match v {
        Visibility::Public => DataPrivacyLayer::K1Public,
        _ => DataPrivacyLayer::K3Confidential,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Visibility::{Granted, Listed, Once, Public, Sealed};

    #[test]
    fn the_table_moves_as_the_transactions_do() {
        let once = GrantPolicy::ONCE.with(GrantPolicy::BOARD);
        assert_eq!(
            step(Sealed, Move::Grant(GrantPolicy::DIRECT)),
            Ok(Landing::InPlace(Granted))
        );
        assert_eq!(
            step(Granted, Move::RevokeLast),
            Ok(Landing::InPlace(Sealed))
        );
        assert_eq!(step(Sealed, Move::Grant(once)), Ok(Landing::InPlace(Once)));
        assert_eq!(step(Once, Move::Consume), Ok(Landing::InPlace(Sealed)));
        assert_eq!(step(Sealed, Move::List), Ok(Landing::InPlace(Listed)));
        assert_eq!(step(Listed, Move::Purchase), Ok(Landing::InPlace(Granted)));
        assert_eq!(step(Sealed, Move::Publish), Ok(Landing::NewObject(Public)));
        assert_eq!(step(Public, Move::Reseal), Ok(Landing::NewObject(Sealed)));
    }

    #[test]
    fn public_never_turns_secret_in_place() {
        for m in [
            Move::Grant(GrantPolicy::DIRECT),
            Move::RevokeLast,
            Move::Consume,
            Move::List,
            Move::Purchase,
            Move::Publish,
        ] {
            assert!(step(Public, m).is_err(), "{m:?}");
        }
        assert!(matches!(
            step(Public, Move::Reseal),
            Ok(Landing::NewObject(Sealed))
        ));
        assert!(step(Sealed, Move::Reseal).is_err());
        assert!(step(Sealed, Move::RevokeLast).is_err());
        assert!(step(Sealed, Move::Consume).is_err());
    }

    #[test]
    fn cards_and_layers_hide_everything_but_public_content() {
        assert_eq!(card(Sealed, true), Card::Sealed);
        assert_eq!(card(Granted, false), Card::Sealed);
        assert_eq!(card(Once, false), Card::Sealed);
        assert_eq!(card(Listed, false), Card::Sealed);
        assert_eq!(card(Listed, true), Card::Preview);
        assert_eq!(card(Public, false), Card::Open);
        assert_eq!(layer(Public), DataPrivacyLayer::K1Public);
        assert_eq!(layer(Granted), DataPrivacyLayer::K3Confidential);
    }
}
